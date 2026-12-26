//! Agent 远程工具箱 / Agent remote toolkit
//!
//! 文件分块读写支持断点续传，终端为 Agent 本机 shell，摄像头输出 JPEG 帧，麦克风输出 PCM 片段；
//! 真实摄像头与麦克风使用系统原生采集，演示模式生成合成帧与正弦波用于链路联调

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use portable_pty::{native_pty_system, Child as PtyChild, CommandBuilder, MasterPty, PtySize};
use tokio::sync::mpsc;

use crate::domain::protocol::*;
use crate::remote::capture::{encode_png, Frame};

/// 单块文件传输上限 1 MiB，配合 offset 实现断点续传
pub const FILE_CHUNK_BYTES: usize = 1024 * 1024;
const SHELL_READ_BYTES: usize = 4096;
const MIC_CHUNK_BYTES: usize = 8000;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 解析远程路径：空与 ~ 表示主目录，~ 前缀展开，相对路径基于主目录
fn resolve_remote_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "~" {
        return home_dir();
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        return home_dir().join(rest);
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() {
        path
    } else {
        home_dir().join(path)
    }
}

/// 路径展示：Windows 下去掉 canonicalize 产生的 \\?\ 前缀
fn display_path(path: &Path) -> String {
    let text = path.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        if let Some(stripped) = text.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    text
}

fn send_hello(tx: &mpsc::Sender<AgentHello>, payload: agent_hello::Payload) -> bool {
    tx.blocking_send(AgentHello {
        payload: Some(payload),
    })
    .is_ok()
}

/// 列出远端目录：空路径表示用户主目录，支持 ~ 与相对路径，返回规范化绝对路径
pub fn file_list(req: RemoteFileListRequest) -> RemoteFileListResult {
    let raw_target = resolve_remote_path(&req.path);
    let target = std::fs::canonicalize(&raw_target).unwrap_or(raw_target);
    let mut result = RemoteFileListResult {
        request_id: req.request_id,
        session_id: req.session_id,
        path: display_path(&target),
        entries: Vec::new(),
        error: String::new(),
    };
    let meta = match std::fs::metadata(&target) {
        Ok(m) => m,
        Err(e) => {
            result.error = format!("访问目录 {} 失败: {e}", target.display());
            return result;
        }
    };
    if !meta.is_dir() {
        result.error = format!("{} 不是目录", target.display());
        return result;
    }
    let read_dir = match std::fs::read_dir(&target) {
        Ok(rd) => rd,
        Err(e) => {
            result.error = format!("读取目录 {} 失败: {e}", target.display());
            return result;
        }
    };
    let mut entries = Vec::new();
    for item in read_dir.flatten() {
        let path = item.path();
        let meta = match item.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        entries.push(RemoteFileEntry {
            name: item.file_name().to_string_lossy().to_string(),
            path: display_path(&path),
            is_dir: meta.is_dir(),
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified_at_unix: modified,
        });
        if entries.len() >= 2000 {
            break;
        }
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    result.entries = entries;
    result
}

/// 下载文件分块：从 offset 开始最多读取 1 MiB，支持断点续传
pub fn file_download(req: RemoteFileDownloadRequest) -> RemoteFileData {
    let mut out = RemoteFileData {
        request_id: req.request_id,
        session_id: req.session_id,
        path: req.path.clone(),
        data: Vec::new(),
        size: 0,
        eof: false,
        error: String::new(),
        offset: req.offset,
        next_offset: req.offset,
    };
    let resolved = resolve_remote_path(&req.path);
    let path = resolved.as_path();
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            out.error = format!("打开文件 {} 失败: {e}", path.display());
            return out;
        }
    };
    let total = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => {
            out.error = format!("读取文件信息失败: {e}");
            return out;
        }
    };
    out.size = total;
    if req.offset > total {
        out.error = format!("续传偏移 {} 超出文件大小 {total}", req.offset);
        return out;
    }
    if let Err(e) = file.seek(SeekFrom::Start(req.offset)) {
        out.error = format!("定位文件偏移失败: {e}");
        return out;
    }
    let mut data = Vec::new();
    let mut limited = (&mut file).take(FILE_CHUNK_BYTES as u64);
    if let Err(e) = limited.read_to_end(&mut data) {
        out.error = format!("读取文件失败: {e}");
        return out;
    }
    out.next_offset = req.offset + data.len() as u64;
    out.eof = out.next_offset >= total;
    out.data = data;
    out
}

/// 上传文件分块：offset=0 从头写入，offset>0 按偏移续写
pub fn file_upload(req: RemoteFileUploadRequest) -> RemoteFileUploadAck {
    let mut ack = RemoteFileUploadAck {
        request_id: req.request_id,
        session_id: req.session_id,
        path: req.path.clone(),
        success: false,
        bytes_written: 0,
        error: String::new(),
        offset: req.offset,
        next_offset: req.offset,
        eof: req.eof,
        total_size: 0,
    };
    let resolved = resolve_remote_path(&req.path);
    let path = resolved.as_path();
    ack.path = display_path(path);
    if req.offset == 0 && path.exists() && !req.overwrite {
        ack.error = format!("远端文件已存在且未允许覆盖: {}", path.display());
        return ack;
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                ack.error = format!("创建目录 {} 失败: {e}", parent.display());
                return ack;
            }
        }
    }
    let mut file = match if req.offset == 0 {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
    } else {
        OpenOptions::new().write(true).open(path)
    } {
        Ok(f) => f,
        Err(e) => {
            ack.error = format!("打开目标文件 {} 失败: {e}", path.display());
            return ack;
        }
    };
    if req.offset > 0 {
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len < req.offset {
            ack.error = format!("远端文件大小 {len} 小于续传偏移 {}，请从 0 重新上传", req.offset);
            return ack;
        }
        if let Err(e) = file.seek(SeekFrom::Start(req.offset)) {
            ack.error = format!("定位写入偏移失败: {e}");
            return ack;
        }
    }
    if let Err(e) = file.write_all(&req.data) {
        ack.error = format!("写入文件失败: {e}");
        return ack;
    }
    if let Err(e) = file.flush() {
        ack.error = format!("刷新文件失败: {e}");
        return ack;
    }
    let total = file.metadata().map(|m| m.len()).unwrap_or(req.offset + req.data.len() as u64);
    ack.success = true;
    ack.bytes_written = req.data.len() as u64;
    ack.next_offset = req.offset + req.data.len() as u64;
    ack.total_size = total;
    ack
}

struct ShellProc {
    session_id: String,
    writer: Option<Box<dyn Write + Send>>,
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn PtyChild + Send + Sync>,
}

/// 结束终端进程并释放 PTY 句柄
fn terminate_shell(mut proc: ShellProc) {
    proc.writer = None;
    let _ = proc.child.kill();
    let _ = proc.child.wait();
    drop(proc.master);
}

struct MediaTask {
    session_id: String,
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
}

/// Agent 侧远程工具箱：管理多个终端与媒体采集线程
pub struct AgentToolkit {
    shells: HashMap<String, ShellProc>,
    media: HashMap<String, MediaTask>,
    operator_inputs: HashMap<String, std_mpsc::SyncSender<Vec<u8>>>,
}

impl Default for AgentToolkit {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentToolkit {
    pub fn new() -> Self {
        Self {
            shells: HashMap::new(),
            media: HashMap::new(),
            operator_inputs: HashMap::new(),
        }
    }

    /// 打开本机 PTY 终端：Unix 使用 $SHELL 或 /bin/sh，Windows 使用 cmd.exe
    pub fn open_shell(
        &mut self,
        req: &RemoteShellOpen,
        tx: mpsc::Sender<AgentHello>,
    ) -> RemoteShellOpened {
        let shell_id = req.request_id.trim().to_string();
        let session_id = req.session_id.clone();
        let cwd = {
            let home = home_dir();
            if home.is_dir() {
                home
            } else {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            }
        };
        let program = if cfg!(target_os = "windows") {
            "cmd.exe".to_string()
        } else {
            std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
        };
        let cols = req.cols.clamp(20, 240) as u16;
        let rows = req.rows.clamp(5, 120) as u16;
        let fail = |error: String| RemoteShellOpened {
            request_id: shell_id.clone(),
            session_id: session_id.clone(),
            success: false,
            cwd: cwd.to_string_lossy().to_string(),
            shell: program.clone(),
            error,
        };
        let pair = match native_pty_system().openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        }) {
            Ok(pair) => pair,
            Err(e) => return fail(format!("创建伪终端失败: {e}")),
        };
        let mut cmd = CommandBuilder::new(&program);
        cmd.cwd(&cwd);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        let mut child = match pair.slave.spawn_command(cmd) {
            Ok(child) => child,
            Err(e) => return fail(format!("启动 shell 失败: {e}")),
        };
        // 关闭 slave 端，shell 退出后 master 读取端才能收到 EOF
        drop(pair.slave);
        let reader = match pair.master.try_clone_reader() {
            Ok(reader) => reader,
            Err(e) => {
                let _ = child.kill();
                return fail(format!("获取终端读取端失败: {e}"));
            }
        };
        let writer = match pair.master.take_writer() {
            Ok(writer) => writer,
            Err(e) => {
                let _ = child.kill();
                return fail(format!("获取终端写入端失败: {e}"));
            }
        };
        spawn_shell_reader(reader, shell_id.clone(), session_id.clone(), tx);
        self.shells.insert(
            shell_id.clone(),
            ShellProc {
                session_id: session_id.clone(),
                writer: Some(writer),
                master: pair.master,
                child,
            },
        );
        RemoteShellOpened {
            request_id: shell_id,
            session_id,
            success: true,
            cwd: cwd.to_string_lossy().to_string(),
            shell: program,
            error: String::new(),
        }
    }

    pub fn shell_input(&mut self, req: &RemoteShellInput) {
        let Some(proc) = self.shells.get_mut(req.request_id.trim()) else {
            return;
        };
        if proc.session_id != req.session_id {
            return;
        }
        if let Some(writer) = proc.writer.as_mut() {
            let _ = writer.write_all(&req.data);
            let _ = writer.flush();
        }
    }

    /// 调整终端行列数：浏览器 xterm 自适应后同步到远端 PTY
    pub fn resize_shell(&mut self, req: &RemoteShellResize) {
        let Some(proc) = self.shells.get_mut(req.request_id.trim()) else {
            return;
        };
        if proc.session_id != req.session_id {
            return;
        }
        let cols = req.cols.clamp(20, 240) as u16;
        let rows = req.rows.clamp(5, 120) as u16;
        let _ = proc.master.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        });
    }

    pub fn close_shell(&mut self, req: &RemoteShellClose) {
        let shell_id = req.request_id.trim().to_string();
        let matched = self
            .shells
            .get(&shell_id)
            .map(|p| p.session_id == req.session_id)
            .unwrap_or(false);
        if matched {
            if let Some(proc) = self.shells.remove(&shell_id) {
                terminate_shell(proc);
            }
        }
    }

    /// 启动摄像头或麦克风采集：失败时回传 RemoteMediaResult 说明原因
    pub fn start_media(
        &mut self,
        req: &RemoteMediaStart,
        tx: mpsc::Sender<AgentHello>,
        demo_data: bool,
    ) {
        let kind = RemoteMediaKind::try_from(req.kind).unwrap_or(RemoteMediaKind::Unspecified);
        if kind == RemoteMediaKind::Unspecified {
            send_media_result(
                &tx,
                &req.request_id,
                &req.session_id,
                kind,
                false,
                0,
                0,
                "",
                "不支持的媒体类型",
            );
            return;
        }
        if matches!(
            kind,
            RemoteMediaKind::OperatorCamera | RemoteMediaKind::OperatorMicrophone
        ) {
            self.start_operator_media(req, kind, tx);
            return;
        }
        let key = media_key(&req.session_id, kind);
        if let Some(existing) = self.media.remove(&key) {
            existing.stop.store(true, Ordering::SeqCst);
            if let Ok(mut slot) = existing.child.lock() {
                if let Some(child) = slot.as_mut() {
                    let _ = child.kill();
                }
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let child_slot = Arc::new(Mutex::new(None::<Child>));
        let request_id = req.request_id.clone();
        let session_id = req.session_id.clone();
        let fps = req.fps.clamp(1, 10);
        let stop_thread = stop.clone();
        let child_thread = child_slot.clone();
        let tx_thread = tx.clone();
        let spawn = thread::Builder::new()
            .name(format!("rg-media-{}", kind as i32))
            .spawn(move || {
                run_media(
                    &request_id,
                    &session_id,
                    kind,
                    fps,
                    demo_data,
                    tx_thread,
                    stop_thread,
                    child_thread,
                );
            });
        if let Err(e) = spawn {
            send_media_result(
                &tx,
                &req.request_id,
                &req.session_id,
                kind,
                false,
                0,
                0,
                "",
                &format!("启动媒体线程失败: {e}"),
            );
            return;
        }
        self.media.insert(
            key,
            MediaTask {
                session_id: req.session_id.clone(),
                stop,
                child: child_slot,
            },
        );
    }

    /// 启动操作端媒体接收：摄像头帧落盘供被控端查看，麦克风 PCM 通过本机扬声器播放
    fn start_operator_media(
        &mut self,
        req: &RemoteMediaStart,
        kind: RemoteMediaKind,
        tx: mpsc::Sender<AgentHello>,
    ) {
        let key = media_key(&req.session_id, kind);
        self.operator_inputs.remove(&key);
        if let Some(existing) = self.media.remove(&key) {
            existing.stop.store(true, Ordering::SeqCst);
            if let Ok(mut slot) = existing.child.lock() {
                if let Some(child) = slot.as_mut() {
                    let _ = child.kill();
                }
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let child_slot = Arc::new(Mutex::new(None::<Child>));
        let (sender, receiver) = std_mpsc::sync_channel::<Vec<u8>>(8);
        let request_id = req.request_id.clone();
        let session_id = req.session_id.clone();
        let stop_thread = stop.clone();
        let tx_thread = tx.clone();
        let spawn = thread::Builder::new()
            .name(format!("rg-media-sink-{}", kind as i32))
            .spawn(move || {
                let mime = match kind {
                    RemoteMediaKind::OperatorCamera => "image/jpeg",
                    _ => "audio/pcm",
                };
                send_media_result(
                    &tx_thread,
                    &request_id,
                    &session_id,
                    kind,
                    true,
                    0,
                    0,
                    mime,
                    "",
                );
                let camera_path = operator_camera_path(&session_id);
                while !stop_thread.load(Ordering::Relaxed) {
                    match receiver.recv_timeout(Duration::from_millis(200)) {
                        Ok(data) => {
                            if data.is_empty() {
                                continue;
                            }
                            if kind == RemoteMediaKind::OperatorCamera {
                                let _ = std::fs::write(&camera_path, &data);
                            } else {
                                play_pcm_chunk(&data);
                            }
                        }
                        Err(std_mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            });
        if let Err(e) = spawn {
            send_media_result(
                &tx,
                &req.request_id,
                &req.session_id,
                kind,
                false,
                0,
                0,
                "",
                &format!("启动操作端媒体接收线程失败: {e}"),
            );
            return;
        }
        self.operator_inputs.insert(key.clone(), sender);
        self.media.insert(
            key,
            MediaTask {
                session_id: req.session_id.clone(),
                stop,
                child: child_slot,
            },
        );
    }

    /// 处理 Master 转发的操作端媒体块：按会话与类型投递给对应接收线程
    pub fn handle_operator_media(&self, chunk: &RemoteMediaChunk) {
        let kind = RemoteMediaKind::try_from(chunk.kind).unwrap_or(RemoteMediaKind::Unspecified);
        if !matches!(
            kind,
            RemoteMediaKind::OperatorCamera | RemoteMediaKind::OperatorMicrophone
        ) {
            return;
        }
        let key = media_key(&chunk.session_id, kind);
        if let Some(sender) = self.operator_inputs.get(&key) {
            let _ = sender.try_send(chunk.data.clone());
        }
    }

    pub fn stop_media(&mut self, req: &RemoteMediaStop) {
        let kind = RemoteMediaKind::try_from(req.kind).unwrap_or(RemoteMediaKind::Unspecified);
        if kind == RemoteMediaKind::Unspecified {
            return;
        }
        let key = media_key(&req.session_id, kind);
        self.operator_inputs.remove(&key);
        if let Some(task) = self.media.remove(&key) {
            task.stop.store(true, Ordering::SeqCst);
            if let Ok(mut slot) = task.child.lock() {
                if let Some(child) = slot.as_mut() {
                    let _ = child.kill();
                }
            }
        }
    }

    /// 会话结束时停止全部终端与媒体采集
    pub fn stop_session(&mut self, session_id: &str) {
        let shell_ids: Vec<String> = self
            .shells
            .iter()
            .filter(|(_, p)| p.session_id == session_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in shell_ids {
            if let Some(proc) = self.shells.remove(&id) {
                terminate_shell(proc);
            }
        }
        let media_keys: Vec<String> = self
            .media
            .iter()
            .filter(|(_, t)| t.session_id == session_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in media_keys {
            self.operator_inputs.remove(&key);
            if let Some(task) = self.media.remove(&key) {
                task.stop.store(true, Ordering::SeqCst);
                if let Ok(mut slot) = task.child.lock() {
                    if let Some(child) = slot.as_mut() {
                        let _ = child.kill();
                    }
                }
            }
        }
    }

    /// 停止全部任务，用于 Agent 断开连接时清理
    pub fn stop_all(&mut self) {
        let shell_ids: Vec<String> = self.shells.keys().cloned().collect();
        for id in shell_ids {
            if let Some(proc) = self.shells.remove(&id) {
                terminate_shell(proc);
            }
        }
        let media_keys: Vec<String> = self.media.keys().cloned().collect();
        for key in media_keys {
            self.operator_inputs.remove(&key);
            if let Some(task) = self.media.remove(&key) {
                task.stop.store(true, Ordering::SeqCst);
                if let Ok(mut slot) = task.child.lock() {
                    if let Some(child) = slot.as_mut() {
                        let _ = child.kill();
                    }
                }
            }
        }
    }
}

impl Drop for AgentToolkit {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn media_key(session_id: &str, kind: RemoteMediaKind) -> String {
    format!("{session_id}:{}", kind as i32)
}

fn operator_camera_path(session_id: &str) -> PathBuf {
    let safe: String = session_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    std::env::temp_dir().join(format!("ransom-guard-operator-camera-{safe}.jpg"))
}

static WAV_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 对讲播放队列：16kHz 单声道 PCM 线性重采样到输出设备采样率
/// [EN] Intercom playback queue: linearly resample 16kHz mono PCM to the output device rate
struct IntercomQueue {
    samples: VecDeque<f32>,
    ratio: f32,
    carry: f32,
    phase: f32,
    channels: usize,
}

impl IntercomQueue {
    fn push_pcm16(&mut self, pcm: &[u8]) {
        for pair in pcm.chunks_exact(2) {
            let sample = i16::from_le_bytes([pair[0], pair[1]]) as f32 / 32768.0;
            let mut phase = self.phase;
            while phase < 1.0 {
                let value = self.carry + (sample - self.carry) * phase;
                self.samples.push_back(value);
                phase += self.ratio;
            }
            self.phase = phase - 1.0;
            self.carry = sample;
        }
        let cap = 48000usize * self.channels;
        while self.samples.len() > cap {
            self.samples.pop_front();
        }
    }

    fn next(&mut self) -> f32 {
        self.samples.pop_front().unwrap_or(0.0)
    }
}

fn intercom_sender() -> Option<&'static std_mpsc::SyncSender<Vec<u8>>> {
    static TX: OnceLock<Option<std_mpsc::SyncSender<Vec<u8>>>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = std_mpsc::sync_channel::<Vec<u8>>(16);
        thread::Builder::new()
            .name("rg-intercom-play".to_string())
            .spawn(move || run_intercom_player(rx))
            .ok()
            .map(|_| tx)
    })
    .as_ref()
}

/// 常驻对讲播放线程：独占输出流并把收到的 PCM 块推入重采样队列
/// [EN] Persistent intercom playback thread owning the output stream and queue
fn run_intercom_player(rx: std_mpsc::Receiver<Vec<u8>>) {
    use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};

    let host = cpal::default_host();
    let Some(device) = host.default_output_device() else {
        return;
    };
    let Ok(supported) = device.default_output_config() else {
        return;
    };
    if supported.sample_format() != cpal::SampleFormat::F32 {
        return;
    }
    let config: cpal::StreamConfig = supported.into();
    let channels = config.channels as usize;
    let queue = Arc::new(Mutex::new(IntercomQueue {
        samples: VecDeque::new(),
        ratio: 16000.0 / config.sample_rate.0.max(1) as f32,
        carry: 0.0,
        phase: 0.0,
        channels,
    }));
    let callback_queue = queue.clone();
    let Ok(stream) = device.build_output_stream(
        &config,
        move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
            if let Ok(mut guard) = callback_queue.lock() {
                for frame in data.chunks_mut(channels) {
                    let value = guard.next();
                    for slot in frame.iter_mut() {
                        *slot = value;
                    }
                }
            }
        },
        |err| log::warn!("对讲播放错误: {err}"),
        None,
    ) else {
        return;
    };
    if stream.play().is_err() {
        return;
    }
    while let Ok(pcm) = rx.recv() {
        if let Ok(mut guard) = queue.lock() {
            guard.push_pcm16(&pcm);
        }
    }
    drop(stream);
}

/// 将 16kHz 单声道 16 位 PCM 推入常驻输出流，失败时回退到系统播放器
fn play_pcm_chunk(pcm: &[u8]) {
    if pcm.len() < 2 {
        return;
    }
    if let Some(tx) = intercom_sender() {
        match tx.try_send(pcm.to_vec()) {
            Ok(()) => return,
            Err(std_mpsc::TrySendError::Full(_)) => return,
            Err(std_mpsc::TrySendError::Disconnected(_)) => {}
        }
    }
    let seq = WAV_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "ransom-guard-intercom-{}-{seq}.wav",
        std::process::id()
    ));
    if std::fs::write(&path, pcm_to_wav(pcm)).is_err() {
        return;
    }
    let _ = play_wav_file(&path);
    let _ = std::fs::remove_file(&path);
}

fn pcm_to_wav(pcm: &[u8]) -> Vec<u8> {
    let data_len = pcm.len() as u32;
    let mut out = Vec::with_capacity(44 + pcm.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&16000u32.to_le_bytes());
    out.extend_from_slice(&(16000u32 * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(pcm);
    out
}

fn play_wav_file(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = Command::new("afplay");
        c.arg(path);
        c
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let escaped = path.to_string_lossy().replace('\'', "''");
        let script = format!("(New-Object Media.SoundPlayer '{escaped}').PlaySync()");
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-Command", &script]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut c = Command::new("aplay");
        c.arg("-q").arg(path);
        c
    };
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        return Ok(());
    }
    #[cfg(any(unix, windows))]
    {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn()?;
        child.wait()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_remote_path_expands_tilde_and_relative() {
        let home = home_dir();
        assert_eq!(resolve_remote_path(""), home);
        assert_eq!(resolve_remote_path("~"), home);
        assert_eq!(resolve_remote_path("~/Documents"), home.join("Documents"));
        assert_eq!(resolve_remote_path("Documents"), home.join("Documents"));
        let temp = std::env::temp_dir();
        assert_eq!(resolve_remote_path(&temp.to_string_lossy()), temp);
    }

    #[test]
    fn file_list_accepts_tilde_path() {
        let result = file_list(RemoteFileListRequest {
            request_id: "req".into(),
            session_id: "sess".into(),
            agent_id: "agent".into(),
            path: "~".into(),
        });
        assert!(result.error.is_empty(), "{}", result.error);
        assert!(!result.path.is_empty());
    }

    #[test]
    fn pty_shell_echoes_input_and_resizes() {
        let (tx, mut rx) = mpsc::channel::<AgentHello>(64);
        let mut toolkit = AgentToolkit::new();
        let opened = toolkit.open_shell(
            &RemoteShellOpen {
                request_id: "sh-test".into(),
                session_id: "sess".into(),
                agent_id: "agent".into(),
                cols: 100,
                rows: 30,
            },
            tx,
        );
        assert!(opened.success, "{}", opened.error);
        let command = if cfg!(windows) {
            b"echo pty-ok\r\n".to_vec()
        } else {
            b"echo pty-ok\n".to_vec()
        };
        toolkit.shell_input(&RemoteShellInput {
            request_id: "sh-test".into(),
            session_id: "sess".into(),
            agent_id: "agent".into(),
            data: command,
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut collected = Vec::new();
        while Instant::now() < deadline {
            match rx.try_recv() {
                Ok(AgentHello {
                    payload: Some(agent_hello::Payload::RemoteShellOutput(output)),
                }) => {
                    collected.extend_from_slice(&output.data);
                    if String::from_utf8_lossy(&collected).contains("pty-ok") {
                        break;
                    }
                }
                Ok(_) => {}
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
        assert!(
            String::from_utf8_lossy(&collected).contains("pty-ok"),
            "pty output={:?}",
            String::from_utf8_lossy(&collected)
        );
        toolkit.resize_shell(&RemoteShellResize {
            request_id: "sh-test".into(),
            session_id: "sess".into(),
            agent_id: "agent".into(),
            cols: 120,
            rows: 40,
        });
        toolkit.close_shell(&RemoteShellClose {
            request_id: "sh-test".into(),
            session_id: "sess".into(),
            agent_id: "agent".into(),
        });
    }
}

fn spawn_shell_reader(
    mut reader: impl Read + Send + 'static,
    shell_id: String,
    session_id: String,
    tx: mpsc::Sender<AgentHello>,
) {
    let _ = thread::Builder::new()
        .name("rg-shell-reader".to_string())
        .spawn(move || {
            let mut buf = [0u8; SHELL_READ_BYTES];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        send_hello(
                            &tx,
                            agent_hello::Payload::RemoteShellOutput(RemoteShellOutput {
                                request_id: shell_id,
                                session_id,
                                data: Vec::new(),
                                eof: true,
                                error: String::new(),
                                offset: 0,
                            }),
                        );
                        break;
                    }
                    Ok(n) => {
                        if !send_hello(
                            &tx,
                            agent_hello::Payload::RemoteShellOutput(RemoteShellOutput {
                                request_id: shell_id.clone(),
                                session_id: session_id.clone(),
                                data: buf[..n].to_vec(),
                                eof: false,
                                error: String::new(),
                                offset: 0,
                            }),
                        ) {
                            break;
                        }
                    }
                    Err(e) => {
                        send_hello(
                            &tx,
                            agent_hello::Payload::RemoteShellOutput(RemoteShellOutput {
                                request_id: shell_id,
                                session_id,
                                data: Vec::new(),
                                eof: true,
                                error: format!("读取终端输出失败: {e}"),
                                offset: 0,
                            }),
                        );
                        break;
                    }
                }
            }
        });
}

fn send_media_result(
    tx: &mpsc::Sender<AgentHello>,
    request_id: &str,
    session_id: &str,
    kind: RemoteMediaKind,
    success: bool,
    width: u32,
    height: u32,
    mime: &str,
    error: &str,
) {
    send_hello(
        tx,
        agent_hello::Payload::RemoteMediaResult(RemoteMediaResult {
            request_id: request_id.to_string(),
            session_id: session_id.to_string(),
            kind: kind as i32,
            success,
            width,
            height,
            mime: mime.to_string(),
            error: error.to_string(),
        }),
    );
}

fn send_media_chunk(
    tx: &mpsc::Sender<AgentHello>,
    request_id: &str,
    session_id: &str,
    kind: RemoteMediaKind,
    seq: u64,
    data: Vec<u8>,
    width: u32,
    height: u32,
    mime: &str,
    error: &str,
) -> bool {
    send_hello(
        tx,
        agent_hello::Payload::RemoteMediaChunk(RemoteMediaChunk {
            request_id: request_id.to_string(),
            session_id: session_id.to_string(),
            kind: kind as i32,
            seq,
            data,
            width,
            height,
            mime: mime.to_string(),
            error: error.to_string(),
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_media(
    request_id: &str,
    session_id: &str,
    kind: RemoteMediaKind,
    fps: u32,
    demo_data: bool,
    tx: mpsc::Sender<AgentHello>,
    stop: Arc<AtomicBool>,
    _child_slot: Arc<Mutex<Option<Child>>>,
) {
    if demo_data {
        run_demo_media(request_id, session_id, kind, fps, &tx, &stop);
        return;
    }
    let outcome = if kind == RemoteMediaKind::Camera {
        run_camera_native(request_id, session_id, fps, &tx, &stop)
    } else {
        run_mic_native(request_id, session_id, &tx, &stop)
    };
    if let Err(message) = outcome {
        if !stop.load(Ordering::Relaxed) {
            send_media_result(&tx, request_id, session_id, kind, false, 0, 0, "", &message);
        }
    }
}

fn run_demo_media(
    request_id: &str,
    session_id: &str,
    kind: RemoteMediaKind,
    fps: u32,
    tx: &mpsc::Sender<AgentHello>,
    stop: &Arc<AtomicBool>,
) {
    if kind == RemoteMediaKind::Camera {
        send_media_result(
            tx,
            request_id,
            session_id,
            kind,
            true,
            320,
            200,
            "image/png",
            "",
        );
        let interval = Duration::from_millis(1000 / fps.max(1) as u64).max(Duration::from_millis(200));
        let mut seq = 0u64;
        while !stop.load(Ordering::Relaxed) {
            seq += 1;
            let frame = demo_camera_frame(seq);
            match encode_png(&frame) {
                Ok(png) => {
                    if !send_media_chunk(
                        tx,
                        request_id,
                        session_id,
                        kind,
                        seq,
                        png,
                        frame.width,
                        frame.height,
                        "image/png",
                        "",
                    ) {
                        break;
                    }
                }
                Err(e) => {
                    send_media_chunk(tx, request_id, session_id, kind, seq, Vec::new(), 0, 0, "", &e);
                    break;
                }
            }
            thread::sleep(interval);
        }
        return;
    }
    send_media_result(tx, request_id, session_id, kind, true, 0, 0, "audio/pcm", "");
    let mut seq = 0u64;
    let mut phase = 0u32;
    while !stop.load(Ordering::Relaxed) {
        seq += 1;
        let mut pcm = Vec::with_capacity(MIC_CHUNK_BYTES);
        for i in 0..(MIC_CHUNK_BYTES / 2) {
            let t = (phase + i as u32) % 32;
            let sample = ((t as i32 - 16) * 1200) as i16;
            pcm.extend_from_slice(&sample.to_le_bytes());
        }
        phase = phase.wrapping_add((MIC_CHUNK_BYTES / 2) as u32);
        if !send_media_chunk(
            tx,
            request_id,
            session_id,
            kind,
            seq,
            pcm,
            0,
            0,
            "audio/pcm",
            "",
        ) {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn demo_camera_frame(seq: u64) -> Frame {
    let width = 320u32;
    let height = 200u32;
    let mut rgba = vec![0u8; (width * height * 4) as usize];
    let shift = (seq as u32 * 18) % width;
    for y in 0..height {
        for x in 0..width {
            let idx = ((y * width + x) * 4) as usize;
            let bx = (x + shift) % width;
            let wave = ((x / 16 + y / 16 + seq as u32) % 2) * 28;
            rgba[idx] = (40 + bx / 4) as u8;
            rgba[idx + 1] = (140 + wave) as u8;
            rgba[idx + 2] = (200 - bx / 6) as u8;
            rgba[idx + 3] = 0xff;
        }
    }
    Frame {
        width,
        height,
        rgba,
    }
}

/// 原生摄像头采集：逐帧解码为 RGBA 后编码 JPEG 回传，不依赖外部 ffmpeg
/// [EN] Native camera capture: decode frames to RGBA and stream JPEG chunks without external ffmpeg
fn run_camera_native(
    request_id: &str,
    session_id: &str,
    fps: u32,
    tx: &mpsc::Sender<AgentHello>,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    use nokhwa::pixel_format::RgbAFormat;
    use nokhwa::utils::{ApiBackend, RequestedFormat, RequestedFormatType};
    use nokhwa::Camera;

    let devices = nokhwa::query(ApiBackend::Auto)
        .map_err(|e| format!("枚举摄像头设备失败: {e}"))?;
    let Some(info) = devices.first() else {
        return Err("未检测到可用的摄像头设备".to_string());
    };
    let format = RequestedFormat::new::<RgbAFormat>(RequestedFormatType::AbsoluteHighestFrameRate);
    let mut camera =
        Camera::new(info.index().clone(), format).map_err(|e| format!("打开摄像头失败: {e}"))?;
    camera
        .open_stream()
        .map_err(|e| format!("启动摄像头失败: {e}"))?;
    send_media_result(
        tx,
        request_id,
        session_id,
        RemoteMediaKind::Camera,
        true,
        0,
        0,
        "image/jpeg",
        "",
    );
    let interval = Duration::from_millis((1000 / fps.clamp(1, 15) as u64).max(66));
    let mut seq = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        match camera.frame() {
            Ok(frame) => match frame.decode_image::<RgbAFormat>() {
                Ok(decoded) => {
                    let width = decoded.width();
                    let height = decoded.height();
                    let raw = decoded.as_raw();
                    let mut rgb = Vec::with_capacity((width * height * 3) as usize);
                    for pixel in raw.chunks_exact(4) {
                        rgb.extend_from_slice(&pixel[..3]);
                    }
                    let mut jpeg = Vec::new();
                    let encoder = jpeg_encoder::Encoder::new(&mut jpeg, 75);
                    if let Err(e) = encoder.encode(
                        &rgb,
                        width as u16,
                        height as u16,
                        jpeg_encoder::ColorType::Rgb,
                    ) {
                        send_media_chunk(
                            tx,
                            request_id,
                            session_id,
                            RemoteMediaKind::Camera,
                            0,
                            Vec::new(),
                            0,
                            0,
                            "",
                            &format!("摄像头帧编码失败: {e}"),
                        );
                        break;
                    }
                    seq += 1;
                    if !send_media_chunk(
                        tx,
                        request_id,
                        session_id,
                        RemoteMediaKind::Camera,
                        seq,
                        jpeg,
                        width,
                        height,
                        "image/jpeg",
                        "",
                    ) {
                        break;
                    }
                }
                Err(e) => {
                    send_media_chunk(
                        tx,
                        request_id,
                        session_id,
                        RemoteMediaKind::Camera,
                        0,
                        Vec::new(),
                        0,
                        0,
                        "",
                        &format!("摄像头帧解码失败: {e}"),
                    );
                    break;
                }
            },
            Err(e) => {
                send_media_chunk(
                    tx,
                    request_id,
                    session_id,
                    RemoteMediaKind::Camera,
                    0,
                    Vec::new(),
                    0,
                    0,
                    "",
                    &format!("读取摄像头帧失败: {e}"),
                );
                break;
            }
        }
        let elapsed = started.elapsed();
        if elapsed < interval {
            thread::sleep(interval - elapsed);
        }
    }
    let _ = camera.stop_stream();
    Ok(())
}

/// 麦克风重采样缓冲：设备采样率多声道混为单声道并线性重采样到 16kHz 16 位 PCM
/// [EN] Microphone resampler: downmix channels to mono and linearly resample to 16kHz PCM16
struct MicResampler {
    channels: usize,
    step: f32,
    pending: Vec<f32>,
    pos: f32,
}

impl MicResampler {
    fn new(channels: usize, device_rate: u32) -> Self {
        Self {
            channels: channels.max(1),
            step: device_rate.max(1) as f32 / 16000.0,
            pending: Vec::new(),
            pos: 0.0,
        }
    }

    fn push(&mut self, samples: &[f32]) {
        for frame in samples.chunks_exact(self.channels) {
            let sum: f32 = frame.iter().sum();
            self.pending.push(sum / self.channels as f32);
        }
        if self.pending.len() > 48000 {
            let drop = self.pending.len() - 24000;
            self.pending.drain(..drop);
        }
    }

    fn drain_pcm(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut index = self.pos;
        while (index as usize) + 1 < self.pending.len() {
            let i = index as usize;
            let frac = index - i as f32;
            let sample = self.pending[i] * (1.0 - frac) + self.pending[i + 1] * frac;
            let value = (sample.clamp(-1.0, 1.0) * 32767.0) as i16;
            out.extend_from_slice(&value.to_le_bytes());
            index += self.step;
        }
        let consumed = index as usize;
        if consumed > 0 && consumed <= self.pending.len() {
            self.pending.drain(..consumed);
        }
        self.pos = index - consumed as f32;
        out
    }
}

fn build_mic_stream(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    format: cpal::SampleFormat,
    resampler: Arc<Mutex<MicResampler>>,
) -> Result<cpal::Stream, String> {
    use cpal::traits::DeviceTrait;
    use cpal::{FromSample, Sample, SizedSample};

    fn build<T>(
        device: &cpal::Device,
        config: &cpal::StreamConfig,
        resampler: Arc<Mutex<MicResampler>>,
    ) -> Result<cpal::Stream, String>
    where
        T: SizedSample + FromSample<f32>,
        f32: FromSample<T>,
    {
        device
            .build_input_stream(
                config,
                move |data: &[T], _: &cpal::InputCallbackInfo| {
                    if let Ok(mut guard) = resampler.lock() {
                        let mono: Vec<f32> =
                            data.iter().map(|&sample| f32::from_sample(sample)).collect();
                        guard.push(&mono);
                    }
                },
                |err| log::warn!("麦克风采集错误: {err}"),
                None,
            )
            .map_err(|e| format!("启动麦克风采集失败: {e}"))
    }

    match format {
        cpal::SampleFormat::F32 => build::<f32>(device, config, resampler),
        cpal::SampleFormat::I16 => build::<i16>(device, config, resampler),
        cpal::SampleFormat::U16 => build::<u16>(device, config, resampler),
        other => Err(format!("不支持的麦克风采样格式: {other:?}")),
    }
}

fn run_mic_native(
    request_id: &str,
    session_id: &str,
    tx: &mpsc::Sender<AgentHello>,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};

    let host = cpal::default_host();
    let device = host
        .default_input_device()
        .ok_or_else(|| "未找到可用的麦克风设备".to_string())?;
    let supported = device
        .default_input_config()
        .map_err(|e| format!("读取麦克风配置失败: {e}"))?;
    let sample_format = supported.sample_format();
    let config: cpal::StreamConfig = supported.into();
    let resampler = Arc::new(Mutex::new(MicResampler::new(
        config.channels as usize,
        config.sample_rate.0,
    )));
    let stream = build_mic_stream(&device, &config, sample_format, resampler.clone())?;
    stream
        .play()
        .map_err(|e| format!("启动麦克风采集流失败: {e}"))?;
    send_media_result(
        tx,
        request_id,
        session_id,
        RemoteMediaKind::Microphone,
        true,
        0,
        0,
        "audio/pcm",
        "",
    );
    let mut seq = 0u64;
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
        let pcm = resampler
            .lock()
            .map(|mut guard| guard.drain_pcm())
            .unwrap_or_default();
        if pcm.is_empty() {
            continue;
        }
        seq += 1;
        if !send_media_chunk(
            tx,
            request_id,
            session_id,
            RemoteMediaKind::Microphone,
            seq,
            pcm,
            0,
            0,
            "audio/pcm",
            "",
        ) {
            break;
        }
    }
    drop(stream);
    Ok(())
}

/// 供 Agent 判断工具请求是否仍在活跃会话内
pub fn session_active(runtime: &crate::remote::RemoteRuntime, session_id: &str) -> bool {
    runtime.active_session_id() == Some(session_id.trim())
}

/// 当前时间戳供调用方复用
pub fn current_unix() -> i64 {
    now_unix()
}

/// 记录最近一次媒体启动时间，用于诊断
pub fn started_at() -> Instant {
    Instant::now()
}

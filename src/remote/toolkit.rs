//! Agent 远程工具箱 / Agent remote toolkit
//!
//! 文件分块读写支持断点续传，终端为 Agent 本机 shell，摄像头输出 PNG 帧，麦克风输出 PCM 片段；
//! 真实摄像头与麦克风依赖 ffmpeg，演示模式生成合成帧与正弦波用于链路联调

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;

use crate::protocol::*;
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

fn send_hello(tx: &mpsc::Sender<AgentHello>, payload: agent_hello::Payload) -> bool {
    tx.blocking_send(AgentHello {
        payload: Some(payload),
    })
    .is_ok()
}

/// 列出远端目录：空路径表示用户主目录，目录在前按名称排序
pub fn file_list(req: RemoteFileListRequest) -> RemoteFileListResult {
    let target = if req.path.trim().is_empty() {
        home_dir()
    } else {
        PathBuf::from(req.path.trim())
    };
    let mut result = RemoteFileListResult {
        request_id: req.request_id,
        session_id: req.session_id,
        path: target.to_string_lossy().to_string(),
        entries: Vec::new(),
        error: String::new(),
    };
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
            path: path.to_string_lossy().to_string(),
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
    let path = Path::new(req.path.trim());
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
    let path = Path::new(req.path.trim());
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
    stdin: Option<ChildStdin>,
    child: Child,
}

struct MediaTask {
    session_id: String,
    kind: RemoteMediaKind,
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
}

/// Agent 侧远程工具箱：管理多个终端与媒体采集线程
pub struct AgentToolkit {
    shells: HashMap<String, ShellProc>,
    media: HashMap<String, MediaTask>,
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
        }
    }

    /// 打开本机 shell：Unix 使用 $SHELL 或 /bin/sh，Windows 使用 cmd.exe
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
        let (program, args): (String, Vec<String>) = if cfg!(target_os = "windows") {
            ("cmd.exe".to_string(), vec!["/Q".to_string()])
        } else {
            (
                std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string()),
                vec!["-i".to_string()],
            )
        };
        let mut command = Command::new(&program);
        command
            .args(&args)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("TERM", "xterm-256color");
        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => {
                return RemoteShellOpened {
                    request_id: shell_id,
                    session_id,
                    success: false,
                    cwd: cwd.to_string_lossy().to_string(),
                    shell: program,
                    error: format!("启动 shell 失败: {e}"),
                };
            }
        };
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        if let Some(out) = stdout {
            spawn_shell_reader(out, shell_id.clone(), session_id.clone(), tx.clone());
        }
        if let Some(err) = stderr {
            spawn_shell_reader(err, shell_id.clone(), session_id.clone(), tx);
        }
        self.shells.insert(
            shell_id.clone(),
            ShellProc {
                session_id: session_id.clone(),
                stdin,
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
        if let Some(stdin) = proc.stdin.as_mut() {
            let _ = stdin.write_all(&req.data);
            let _ = stdin.flush();
        }
    }

    pub fn close_shell(&mut self, req: &RemoteShellClose) {
        let shell_id = req.request_id.trim().to_string();
        let matched = self
            .shells
            .get(&shell_id)
            .map(|p| p.session_id == req.session_id)
            .unwrap_or(false);
        if matched {
            if let Some(mut proc) = self.shells.remove(&shell_id) {
                let _ = proc.child.kill();
                let _ = proc.child.wait();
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
                kind,
                stop,
                child: child_slot,
            },
        );
    }

    pub fn stop_media(&mut self, req: &RemoteMediaStop) {
        let kind = RemoteMediaKind::try_from(req.kind).unwrap_or(RemoteMediaKind::Unspecified);
        if kind == RemoteMediaKind::Unspecified {
            return;
        }
        let key = media_key(&req.session_id, kind);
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
            if let Some(mut proc) = self.shells.remove(&id) {
                let _ = proc.child.kill();
                let _ = proc.child.wait();
            }
        }
        let media_keys: Vec<String> = self
            .media
            .iter()
            .filter(|(_, t)| t.session_id == session_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in media_keys {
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
            if let Some(mut proc) = self.shells.remove(&id) {
                let _ = proc.child.kill();
                let _ = proc.child.wait();
            }
        }
        let media_keys: Vec<String> = self.media.keys().cloned().collect();
        for key in media_keys {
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
    child_slot: Arc<Mutex<Option<Child>>>,
) {
    if demo_data {
        run_demo_media(request_id, session_id, kind, fps, &tx, &stop);
        return;
    }
    match spawn_ffmpeg(kind, fps) {
        Ok(mut child) => {
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            if let Ok(mut slot) = child_slot.lock() {
                *slot = Some(child);
            }
            let err_buf = Arc::new(Mutex::new(String::new()));
            if let Some(err) = stderr {
                let err_buf = err_buf.clone();
                let _ = thread::Builder::new()
                    .name("rg-media-stderr".to_string())
                    .spawn(move || {
                        let mut reader = err;
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = reader.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if let Ok(mut text) = err_buf.lock() {
                                text.push_str(&String::from_utf8_lossy(&buf[..n]));
                                if text.len() > 2000 {
                                    let keep = text.len() - 1000;
                                    *text = text[keep..].to_string();
                                }
                            }
                        }
                    });
            }
            let Some(stdout) = stdout else {
                send_media_result(
                    &tx,
                    request_id,
                    session_id,
                    kind,
                    false,
                    0,
                    0,
                    "",
                    "媒体进程缺少输出管道",
                );
                return;
            };
            let (width, height, mime) = if kind == RemoteMediaKind::Camera {
                (640, 480, "image/png")
            } else {
                (0, 0, "audio/pcm")
            };
            send_media_result(
                &tx,
                request_id,
                session_id,
                kind,
                true,
                width,
                height,
                mime,
                "",
            );
            let exit_error = match kind {
                RemoteMediaKind::Camera => read_png_stream(
                    stdout,
                    request_id,
                    session_id,
                    &tx,
                    &stop,
                ),
                _ => read_pcm_stream(stdout, request_id, session_id, &tx, &stop),
            };
            if !stop.load(Ordering::Relaxed) {
                let detail = err_buf.lock().map(|s| s.trim().to_string()).unwrap_or_default();
                let message = if detail.is_empty() {
                    "媒体采集进程已退出，请检查设备与系统权限".to_string()
                } else {
                    format!("媒体采集失败: {detail}")
                };
                let _ = exit_error;
                send_media_chunk(
                    &tx,
                    request_id,
                    session_id,
                    kind,
                    0,
                    Vec::new(),
                    0,
                    0,
                    "",
                    &message,
                );
            }
        }
        Err(e) => {
            send_media_result(&tx, request_id, session_id, kind, false, 0, 0, "", &e);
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

/// 启动 ffmpeg 采集：macOS 使用 avfoundation，Windows 使用 dshow，Linux 使用 v4l2 与 alsa
fn spawn_ffmpeg(kind: RemoteMediaKind, fps: u32) -> Result<Child, String> {
    let mut command = Command::new("ffmpeg");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.args(["-hide_banner", "-loglevel", "error"]);
    if cfg!(target_os = "macos") {
        if kind == RemoteMediaKind::Camera {
            command.args([
                "-f",
                "avfoundation",
                "-framerate",
                &fps.to_string(),
                "-video_size",
                "640x480",
                "-i",
                "0:none",
                "-f",
                "image2pipe",
                "-vcodec",
                "png",
                "-",
            ]);
        } else {
            command.args([
                "-f",
                "avfoundation",
                "-i",
                ":0",
                "-f",
                "s16le",
                "-ar",
                "16000",
                "-ac",
                "1",
                "-",
            ]);
        }
    } else if cfg!(target_os = "windows") {
        let device = list_dshow_device(kind)?;
        if kind == RemoteMediaKind::Camera {
            command.args([
                "-f",
                "dshow",
                "-framerate",
                &fps.to_string(),
                "-video_size",
                "640x480",
                "-i",
                &format!("video={device}"),
                "-f",
                "image2pipe",
                "-vcodec",
                "png",
                "-",
            ]);
        } else {
            command.args([
                "-f",
                "dshow",
                "-i",
                &format!("audio={device}"),
                "-f",
                "s16le",
                "-ar",
                "16000",
                "-ac",
                "1",
                "-",
            ]);
        }
    } else if kind == RemoteMediaKind::Camera {
        command.args([
            "-f",
            "v4l2",
            "-framerate",
            &fps.to_string(),
            "-video_size",
            "640x480",
            "-i",
            "/dev/video0",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "-",
        ]);
    } else {
        command.args([
            "-f",
            "alsa",
            "-i",
            "default",
            "-f",
            "s16le",
            "-ar",
            "16000",
            "-ac",
            "1",
            "-",
        ]);
    }
    command
        .spawn()
        .map_err(|e| format!("无法启动 ffmpeg 采集（请安装 ffmpeg 并授予摄像头与麦克风权限）: {e}"))
}

fn list_dshow_device(kind: RemoteMediaKind) -> Result<String, String> {
    let output = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-list_devices",
            "true",
            "-f",
            "dshow",
            "-i",
            "dummy",
        ])
        .output()
        .map_err(|e| format!("无法启动 ffmpeg 枚举设备: {e}"))?;
    let text = String::from_utf8_lossy(&output.stderr);
    let marker = if kind == RemoteMediaKind::Camera {
        "(video)"
    } else {
        "(audio)"
    };
    for line in text.lines() {
        if let Some(pos) = line.find(marker) {
            let before = &line[..pos];
            if let Some(start) = before.find('"') {
                if let Some(end) = before.rfind('"') {
                    if end > start {
                        return Ok(before[start + 1..end].to_string());
                    }
                }
            }
        }
    }
    Err(format!("ffmpeg 未找到可用的{marker}设备"))
}

/// 从 MJPEG 流解析 PNG 帧：按签名与 IEND 块切分并读取 IHDR 宽高
fn read_png_stream(
    mut reader: impl Read,
    request_id: &str,
    session_id: &str,
    tx: &mpsc::Sender<AgentHello>,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    const SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    const IEND: [u8; 12] = [0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130];
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let mut seq = 0u64;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if !stop.load(Ordering::Relaxed) {
                    return Err(format!("读取摄像头流失败: {e}"));
                }
                break;
            }
        };
        pending.extend_from_slice(&buf[..n]);
        loop {
            let Some(start) = find_subslice(&pending, &SIG) else {
                if pending.len() > 1024 * 1024 {
                    pending.clear();
                }
                break;
            };
            if start > 0 {
                pending.drain(..start);
            }
            let Some(end_pos) = find_subslice(&pending[8..], &IEND) else {
                break;
            };
            let frame_end = 8 + end_pos + IEND.len();
            let png = pending[..frame_end].to_vec();
            pending.drain(..frame_end);
            let (width, height) = png_dimensions(&png).unwrap_or((0, 0));
            seq += 1;
            if !send_media_chunk(
                tx,
                request_id,
                session_id,
                RemoteMediaKind::Camera,
                seq,
                png,
                width,
                height,
                "image/png",
                "",
            ) {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let height = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    Some((width, height))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// 读取 PCM 流并按 0.25 秒切片回传
fn read_pcm_stream(
    mut reader: impl Read,
    request_id: &str,
    session_id: &str,
    tx: &mpsc::Sender<AgentHello>,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let mut seq = 0u64;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if !stop.load(Ordering::Relaxed) {
                    return Err(format!("读取麦克风流失败: {e}"));
                }
                break;
            }
        };
        pending.extend_from_slice(&buf[..n]);
        while pending.len() >= MIC_CHUNK_BYTES {
            let chunk: Vec<u8> = pending.drain(..MIC_CHUNK_BYTES).collect();
            seq += 1;
            if !send_media_chunk(
                tx,
                request_id,
                session_id,
                RemoteMediaKind::Microphone,
                seq,
                chunk,
                0,
                0,
                "audio/pcm",
                "",
            ) {
                return Ok(());
            }
        }
    }
    if !pending.is_empty() {
        seq += 1;
        send_media_chunk(
            tx,
            request_id,
            session_id,
            RemoteMediaKind::Microphone,
            seq,
            pending,
            0,
            0,
            "audio/pcm",
            "",
        );
    }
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

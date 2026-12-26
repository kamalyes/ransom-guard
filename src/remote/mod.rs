//! Agent 远程桌面运行时 / Agent remote desktop runtime
//!
//! 采集逻辑移植 RustDesk scrap，键鼠注入移植 RustDesk enigo；
//! 通过既有 Agent 出站长连接回传 PNG 帧并接收 Master 下发的输入事件

pub mod capture;
pub mod input;
pub mod toolkit;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;

use crate::domain::Settings;
use crate::domain::protocol::*;

use capture::{encode_jpeg, fit_capture_size, Frame, ScreenCapture, DEFAULT_JPEG_QUALITY};
use input::{Enigo, Key, KeyboardControllable, MouseButton, MouseControllable};

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 远程桌面授权门控：需授权码包含 remote 模块，企业版自动包含；演示数据模式放行便于联调
pub fn license_allowed(settings: &Settings, demo: bool) -> bool {
    if demo {
        return true;
    }
    match crate::services::license::verify_code(settings.license_code.trim()) {
        Ok(info) if !info.is_uninstall() => info.has_module("remote"),
        _ => false,
    }
}

struct ActiveSession {
    session_id: String,
    expires_at_unix: i64,
    input_enabled: bool,
    stop: Arc<AtomicBool>,
    input_tx: std_mpsc::Sender<RemoteInputEvent>,
}

/// 远程桌面会话运行时：同一时刻只允许一个活跃会话
pub struct RemoteRuntime {
    active: Option<ActiveSession>,
}

impl Default for RemoteRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteRuntime {
    pub fn new() -> Self {
        Self { active: None }
    }

    pub fn active_session_id(&self) -> Option<&str> {
        self.active.as_ref().map(|s| s.session_id.as_str())
    }

    /// 启动会话：校验授权与 TTL，创建输入线程与采集线程
    pub fn start(
        &mut self,
        start: RemoteStart,
        agent_id: &str,
        tx: mpsc::Sender<AgentHello>,
        demo_data: bool,
        settings: &Settings,
    ) -> Result<(), String> {
        let session_id = start.session_id.trim().to_string();
        if session_id.is_empty() {
            return Err("session_id 不能为空".to_string());
        }
        if start.nonce.trim().is_empty() {
            return Err("远程桌面会话缺少一次性 nonce".to_string());
        }
        let now = now_unix();
        if start.expires_at_unix > 0 && now >= start.expires_at_unix {
            return Err("远程桌面会话已过期（TTL）".to_string());
        }
        if !license_allowed(settings, demo_data) {
            return Err("未授权远程桌面模块（需要 remote 模块授权）".to_string());
        }
        self.stop_active();

        let stop = Arc::new(AtomicBool::new(false));
        let mapping = if demo_data {
            InputMapping::identity()
        } else {
            capture::probe_geometry()
                .map(InputMapping::from_geometry)
                .unwrap_or_else(|_| InputMapping::identity())
        };
        let (input_tx, input_rx) = std_mpsc::channel::<RemoteInputEvent>();
        let stop_input = stop.clone();
        thread::Builder::new()
            .name("rg-remote-input".to_string())
            .spawn(move || {
                let mut enigo = input::new_enigo();
                while let Ok(event) = input_rx.recv() {
                    if stop_input.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Err(e) = inject_event(&mut enigo, &event, &mapping) {
                        eprintln!("远程输入注入失败: {e}");
                    }
                }
            })
            .map_err(|e| format!("启动远程输入线程失败: {e}"))?;

        let stop_capture = stop.clone();
        let session_id_cb = session_id.clone();
        let agent_id_cb = agent_id.to_string();
        let fps = start.fps.clamp(1, 30);
        let expires_at = start.expires_at_unix;
        thread::Builder::new()
            .name("rg-remote-capture".to_string())
            .spawn(move || {
                run_capture(
                    &session_id_cb,
                    &agent_id_cb,
                    tx,
                    stop_capture,
                    fps,
                    expires_at,
                    demo_data,
                );
            })
            .map_err(|e| format!("启动远程采集线程失败: {e}"))?;

        self.active = Some(ActiveSession {
            session_id,
            expires_at_unix: start.expires_at_unix,
            input_enabled: start.input_enabled,
            stop,
            input_tx,
        });
        Ok(())
    }

    /// 停止指定会话
    pub fn stop(&mut self, session_id: &str) {
        let matched = self
            .active
            .as_ref()
            .map(|s| s.session_id == session_id)
            .unwrap_or(false);
        if matched {
            self.stop_active();
        }
    }

    /// 停止当前活跃会话
    pub fn stop_active(&mut self) {
        if let Some(active) = self.active.take() {
            active.stop.store(true, Ordering::SeqCst);
            // 丢弃 input_tx 后输入线程会退出
            drop(active.input_tx);
        }
    }

    /// 转发键鼠输入：仅活跃、未过期且开启输入的会话接受
    pub fn input(&mut self, input: RemoteInput) {
        let Some(active) = self.active.as_ref() else {
            return;
        };
        if active.session_id != input.session_id {
            return;
        }
        if !active.input_enabled {
            return;
        }
        if active.expires_at_unix > 0 && now_unix() >= active.expires_at_unix {
            return;
        }
        if let Some(event) = input.event {
            let _ = active.input_tx.send(event);
        }
    }
}

impl Drop for RemoteRuntime {
    fn drop(&mut self) {
        self.stop_active();
    }
}

fn send_status(
    tx: &mpsc::Sender<AgentHello>,
    session_id: &str,
    agent_id: &str,
    success: bool,
    width: u32,
    height: u32,
    error: &str,
) {
    let _ = tx.blocking_send(AgentHello {
        payload: Some(agent_hello::Payload::RemoteStatus(RemoteStatusUpdate {
            session_id: session_id.to_string(),
            agent_id: agent_id.to_string(),
            success,
            width,
            height,
            error: error.to_string(),
        })),
    });
}

fn send_frame(
    tx: &mpsc::Sender<AgentHello>,
    session_id: &str,
    agent_id: &str,
    seq: u64,
    width: u32,
    height: u32,
    data: Vec<u8>,
) -> bool {
    tx.blocking_send(AgentHello {
        payload: Some(agent_hello::Payload::RemoteFrame(RemoteFrame {
            session_id: session_id.to_string(),
            agent_id: agent_id.to_string(),
            seq,
            width,
            height,
            data,
            captured_at_unix: now_unix(),
        })),
    })
    .is_ok()
}

fn run_capture(
    session_id: &str,
    agent_id: &str,
    tx: mpsc::Sender<AgentHello>,
    stop: Arc<AtomicBool>,
    fps: u32,
    expires_at_unix: i64,
    demo_data: bool,
) {
    let interval = Duration::from_millis(1000 / fps.max(1) as u64);
    if demo_data {
        send_status(&tx, session_id, agent_id, true, 320, 200, "");
        let mut seq = 0u64;
        while !stop.load(Ordering::Relaxed) {
            if expires_at_unix > 0 && now_unix() >= expires_at_unix {
                break;
            }
            seq += 1;
            let frame = demo_frame(seq);
            let data = match encode_jpeg(&frame, DEFAULT_JPEG_QUALITY) {
                Ok(data) => data,
                Err(e) => {
                    send_status(&tx, session_id, agent_id, false, 0, 0, &e);
                    return;
                }
            };
            if !send_frame(&tx, session_id, agent_id, seq, frame.width, frame.height, data) {
                break;
            }
            thread::sleep(interval.max(Duration::from_millis(50)));
        }
        return;
    }

    let mut capturer = match ScreenCapture::open(fps) {
        Ok(c) => c,
        Err(e) => {
            send_status(&tx, session_id, agent_id, false, 0, 0, &e);
            return;
        }
    };
    let width = capturer.width();
    let height = capturer.height();
    send_status(&tx, session_id, agent_id, true, width, height, "");
    let mut last_rgba: Vec<u8> = Vec::new();
    let mut seq = 0u64;
    let mut last_sent = Instant::now() - interval;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if expires_at_unix > 0 && now_unix() >= expires_at_unix {
            break;
        }
        match capturer.capture() {
            Ok(Some(frame)) => {
                if frame.rgba != last_rgba {
                    let data = match encode_jpeg(&frame, DEFAULT_JPEG_QUALITY) {
                        Ok(data) => data,
                        Err(e) => {
                            send_status(&tx, session_id, agent_id, false, 0, 0, &e);
                            return;
                        }
                    };
                    seq += 1;
                    if !send_frame(&tx, session_id, agent_id, seq, frame.width, frame.height, data) {
                        break;
                    }
                    // 复用当前帧缓冲作为下一帧对比基准，避免整帧 clone
                    last_rgba = frame.rgba;
                    last_sent = Instant::now();
                }
            }
            Ok(None) => {}
            Err(e) => {
                send_status(&tx, session_id, agent_id, false, 0, 0, &e);
                return;
            }
        }
        let elapsed = last_sent.elapsed();
        if elapsed < interval {
            thread::sleep(interval - elapsed);
        } else {
            thread::sleep(Duration::from_millis(8));
        }
    }
}

/// 演示模式合成画面：随序号移动的色块，便于无屏幕录制权限时联调链路
fn demo_frame(seq: u64) -> Frame {
    let width = 320u32;
    let height = 200u32;
    let mut rgba = vec![0u8; (width * height * 4) as usize];
    let shift = (seq as u32 * 12) % width;
    for y in 0..height {
        for x in 0..width {
            let idx = ((y * width + x) * 4) as usize;
            let bx = (x + shift) % width;
            rgba[idx] = (bx % 256) as u8;
            rgba[idx + 1] = (y % 256) as u8;
            rgba[idx + 2] = ((bx + y) % 256) as u8;
            rgba[idx + 3] = 0xff;
        }
    }
    Frame {
        width,
        height,
        rgba,
    }
}

fn button_from_code(code: i32) -> MouseButton {
    match code {
        1 => MouseButton::Middle,
        2 => MouseButton::Right,
        3 => MouseButton::Back,
        4 => MouseButton::Forward,
        _ => MouseButton::Left,
    }
}

fn modifier_keys(mask: u32) -> Vec<Key> {
    let mut keys = Vec::new();
    if mask & 1 != 0 {
        keys.push(Key::Shift);
    }
    if mask & 2 != 0 {
        keys.push(Key::Control);
    }
    if mask & 4 != 0 {
        keys.push(Key::Alt);
    }
    if mask & 8 != 0 {
        keys.push(Key::Meta);
    }
    keys
}

fn parse_key(name: &str) -> Result<Key, String> {
    let key = match name {
        "Escape" | "Esc" => Key::Escape,
        "Enter" | "Return" => Key::Return,
        "Tab" => Key::Tab,
        "Backspace" => Key::Backspace,
        "Delete" => Key::Delete,
        "Space" => Key::Space,
        "ArrowUp" | "Up" => Key::UpArrow,
        "ArrowDown" | "Down" => Key::DownArrow,
        "ArrowLeft" | "Left" => Key::LeftArrow,
        "ArrowRight" | "Right" => Key::RightArrow,
        "Home" => Key::Home,
        "End" => Key::End,
        "PageUp" => Key::PageUp,
        "PageDown" => Key::PageDown,
        "Insert" => Key::Insert,
        "F1" => Key::F1,
        "F2" => Key::F2,
        "F3" => Key::F3,
        "F4" => Key::F4,
        "F5" => Key::F5,
        "F6" => Key::F6,
        "F7" => Key::F7,
        "F8" => Key::F8,
        "F9" => Key::F9,
        "F10" => Key::F10,
        "F11" => Key::F11,
        "F12" => Key::F12,
        "Shift" => Key::Shift,
        "Control" | "Ctrl" => Key::Control,
        "Alt" | "Option" => Key::Alt,
        "Meta" | "Command" | "Super" => Key::Meta,
        "Minus" => Key::Layout('-'),
        "PlusEquals" | "Equals" => Key::Layout('='),
        "Comma" => Key::Layout(','),
        "Period" => Key::Layout('.'),
        "Slash" => Key::Layout('/'),
        "Backslash" => Key::Layout('\\'),
        "Semicolon" => Key::Layout(';'),
        "Quote" => Key::Layout('\''),
        "OpenBracket" => Key::Layout('['),
        "CloseBracket" => Key::Layout(']'),
        "Backtick" => Key::Layout('`'),
        other => {
            let mut chars = other.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => Key::Layout(c.to_ascii_lowercase()),
                _ => return Err(format!("未知按键: {other}")),
            }
        }
    };
    Ok(key)
}

/// 输入坐标映射：前端坐标位于采集画面像素空间，注入前换算到显示器逻辑点空间
#[derive(Clone, Copy)]
struct InputMapping {
    frame_width: u32,
    frame_height: u32,
    logical_width: u32,
    logical_height: u32,
}

impl InputMapping {
    fn identity() -> Self {
        Self {
            frame_width: 0,
            frame_height: 0,
            logical_width: 0,
            logical_height: 0,
        }
    }

    fn from_geometry(geometry: capture::CaptureGeometry) -> Self {
        let (frame_width, frame_height) =
            fit_capture_size(geometry.pixel_width, geometry.pixel_height);
        Self {
            frame_width,
            frame_height,
            logical_width: geometry.logical_width,
            logical_height: geometry.logical_height,
        }
    }

    fn map(&self, x: i32, y: i32) -> (i32, i32) {
        if self.frame_width == 0 || self.frame_height == 0 || self.logical_width == 0 {
            return (x, y);
        }
        let scale_x = self.logical_width as f64 / self.frame_width as f64;
        let scale_y = self.logical_height as f64 / self.frame_height as f64;
        let mapped_x = (x as f64 * scale_x).round() as i32;
        let mapped_y = (y as f64 * scale_y).round() as i32;
        (
            mapped_x.clamp(0, self.logical_width as i32 - 1),
            mapped_y.clamp(0, self.logical_height as i32 - 1),
        )
    }
}

fn inject_event(
    enigo: &mut Enigo,
    event: &RemoteInputEvent,
    mapping: &InputMapping,
) -> Result<(), String> {
    let kind = RemoteInputKind::try_from(event.kind).unwrap_or(RemoteInputKind::Unspecified);
    match kind {
        RemoteInputKind::Unspecified => {}
        RemoteInputKind::MouseMove => {
            let (x, y) = mapping.map(event.x, event.y);
            enigo.mouse_move_to(x, y);
        }
        RemoteInputKind::MouseDown => {
            let (x, y) = mapping.map(event.x, event.y);
            enigo.mouse_move_to(x, y);
            enigo
                .mouse_down(button_from_code(event.button))
                .map_err(|e| format!("鼠标按下失败: {e}"))?;
        }
        RemoteInputKind::MouseUp => {
            let (x, y) = mapping.map(event.x, event.y);
            enigo.mouse_move_to(x, y);
            enigo.mouse_up(button_from_code(event.button));
        }
        RemoteInputKind::MouseWheel => {
            if event.delta_y != 0 {
                <Enigo as MouseControllable>::mouse_scroll_y(enigo, event.delta_y);
            }
            if event.delta_x != 0 {
                <Enigo as MouseControllable>::mouse_scroll_x(enigo, event.delta_x);
            }
        }
        RemoteInputKind::KeyDown => {
            let key = parse_key(&event.key)?;
            for modifier in modifier_keys(event.modifiers) {
                let _ = enigo.key_down(modifier);
            }
            enigo
                .key_down(key)
                .map_err(|e| format!("按键按下失败: {e}"))?;
        }
        RemoteInputKind::KeyUp => {
            let key = parse_key(&event.key)?;
            enigo.key_up(key);
            for modifier in modifier_keys(event.modifiers) {
                enigo.key_up(modifier);
            }
        }
        RemoteInputKind::Text => {
            if !event.text.is_empty() {
                enigo.key_sequence(&event.text);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_keys() {
        assert_eq!(parse_key("Escape").unwrap(), Key::Escape);
        assert_eq!(parse_key("a").unwrap(), Key::Layout('a'));
        assert_eq!(parse_key("A").unwrap(), Key::Layout('a'));
        assert!(parse_key("NoSuchKey").is_err());
    }

    #[test]
    fn license_gate_requires_remote_module() {
        let settings = Settings::default();
        assert!(!license_allowed(&settings, false));
        assert!(license_allowed(&settings, true));
    }

    #[test]
    fn demo_frame_moves_with_sequence() {
        let a = demo_frame(1);
        let b = demo_frame(2);
        assert_eq!(a.width, 320);
        assert_eq!(a.rgba.len(), 320 * 200 * 4);
        assert_ne!(a.rgba, b.rgba);
    }

    #[test]
    fn input_mapping_scales_frame_to_logical_points() {
        let mapping = InputMapping::from_geometry(capture::CaptureGeometry {
            logical_width: 1512,
            logical_height: 982,
            pixel_width: 3024,
            pixel_height: 1964,
        });
        assert_eq!(mapping.frame_width, 1920);
        assert_eq!(mapping.frame_height, 1247);
        // 画面右下角映射到逻辑点右下角
        assert_eq!(mapping.map(1919, 1246), (1511, 981));
        assert_eq!(mapping.map(0, 0), (0, 0));
    }
}

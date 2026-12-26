//! 远程面板 · 远程画面解码与键鼠输入

#[allow(unused_imports)]
use super::*;

pub(super) struct RemoteViewer {
    pub(super) session_id: String,
    pub(super) agent_id: String,
    pub(super) input_enabled: bool,
    pub(super) frame: Arc<Mutex<Option<(u64, ColorImage)>>>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) input_tx: std_mpsc::Sender<RemoteInputEvent>,
    pub(super) texture: Option<egui::TextureHandle>,
    pub(super) last_seq: u64,
    pub(super) error: Arc<Mutex<Option<String>>>,
}

impl RemoteViewer {
    pub(super) fn start(client: &RemoteClient, session: &RemoteSession) -> Self {
        let session_id = session.session_id.clone();
        let agent_id = session.agent_id.clone();
        let input_enabled = session.input_enabled;
        let frame = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let error = Arc::new(Mutex::new(None));
        let (input_tx, input_rx) = std_mpsc::channel::<RemoteInputEvent>();

        let frame_client = client.clone();
        let frame_slot = frame.clone();
        let frame_stop = stop.clone();
        let frame_error = error.clone();
        let sid = session_id.clone();
        thread::spawn(move || {
            let mut after_seq = 0u64;
            while !frame_stop.load(Ordering::Relaxed) {
                match frame_client.remote_frame(&sid, after_seq) {
                    Ok(resp) => {
                        if !resp.data.is_empty() {
                            match decode_frame(&resp.data) {
                                Ok(img) => {
                                    after_seq = after_seq.max(resp.seq);
                                    if let Ok(mut guard) = frame_slot.lock() {
                                        *guard = Some((resp.seq, img));
                                    }
                                    if let Ok(mut err) = frame_error.lock() {
                                        *err = None;
                                    }
                                }
                                Err(e) => {
                                    if let Ok(mut err) = frame_error.lock() {
                                        *err = Some(e);
                                    }
                                }
                            }
                        } else if resp.seq > after_seq {
                            after_seq = resp.seq;
                        }
                    }
                    Err(e) => {
                        if let Ok(mut err) = frame_error.lock() {
                            *err = Some(e);
                        }
                    }
                }
                thread::sleep(Duration::from_millis(60));
            }
        });

        let input_client = client.clone();
        let input_stop = stop.clone();
        let input_error = error.clone();
        let sid_in = session_id.clone();
        thread::spawn(move || {
            while let Ok(ev) = input_rx.recv() {
                if input_stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Err(e) = input_client.send_remote_input(&sid_in, &ev) {
                    if let Ok(mut err) = input_error.lock() {
                        *err = Some(e);
                    }
                }
            }
        });

        Self {
            session_id,
            agent_id,
            input_enabled,
            frame,
            stop,
            input_tx,
            texture: None,
            last_seq: 0,
            error,
        }
    }

    pub(super) fn send(&self, event: RemoteInputEvent) {
        let _ = self.input_tx.send(event);
    }
}

impl Drop for RemoteViewer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

pub(super) fn decode_frame(data: &[u8]) -> Result<ColorImage, String> {
    if data.starts_with(&[0xff, 0xd8, 0xff]) {
        return decode_jpeg(data);
    }
    decode_png(data)
}

pub(super) fn decode_jpeg(data: &[u8]) -> Result<ColorImage, String> {
    let mut decoder = jpeg_decoder::Decoder::new(std::io::Cursor::new(data));
    let pixels = decoder
        .decode()
        .map_err(|e| format!("解码远程画面失败: {e}"))?;
    let info = decoder
        .info()
        .ok_or_else(|| "解析远程画面失败".to_string())?;
    let size = [info.width as usize, info.height as usize];
    match info.pixel_format {
        jpeg_decoder::PixelFormat::RGB24 => Ok(ColorImage::from_rgb(size, &pixels)),
        jpeg_decoder::PixelFormat::L8 => {
            let mut rgba = Vec::with_capacity(size[0] * size[1] * 4);
            for value in pixels {
                rgba.extend_from_slice(&[value, value, value, 255]);
            }
            Ok(ColorImage::from_rgba_unmultiplied(size, &rgba))
        }
        other => Err(format!("不支持的 JPEG 像素格式: {other:?}")),
    }
}

pub(super) fn decode_png(data: &[u8]) -> Result<ColorImage, String> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(data));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("解析远程画面失败: {e}"))?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("解码远程画面失败: {e}"))?;
    let bytes = &buf[..info.buffer_size()];
    let size = [info.width as usize, info.height as usize];
    match info.color_type {
        png::ColorType::Rgba => Ok(ColorImage::from_rgba_unmultiplied(size, bytes)),
        png::ColorType::Rgb => {
            let mut rgba = Vec::with_capacity(size[0] * size[1] * 4);
            for chunk in bytes.chunks_exact(3) {
                rgba.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            Ok(ColorImage::from_rgba_unmultiplied(size, &rgba))
        }
        other => Err(format!("不支持的远程画面像素格式: {other:?}")),
    }
}

pub(super) fn input_event(kind: RemoteInputKind) -> RemoteInputEvent {
    RemoteInputEvent {
        kind: kind as i32,
        x: 0,
        y: 0,
        button: 0,
        delta_x: 0,
        delta_y: 0,
        key: String::new(),
        text: String::new(),
        modifiers: 0,
    }
}

pub(super) fn modifier_mask(m: &egui::Modifiers) -> u32 {
    let mut mask = 0u32;
    if m.shift {
        mask |= 1;
    }
    if m.ctrl {
        mask |= 2;
    }
    if m.alt {
        mask |= 4;
    }
    if m.command || m.mac_cmd {
        mask |= 8;
    }
    mask
}

pub(super) fn egui_key_special(key: egui::Key) -> Option<&'static str> {
    Some(match key {
        egui::Key::Enter => "Enter",
        egui::Key::Tab => "Tab",
        egui::Key::Backspace => "Backspace",
        egui::Key::Escape => "Escape",
        egui::Key::Delete => "Delete",
        egui::Key::Insert => "Insert",
        egui::Key::Home => "Home",
        egui::Key::End => "End",
        egui::Key::PageUp => "PageUp",
        egui::Key::PageDown => "PageDown",
        egui::Key::ArrowUp => "ArrowUp",
        egui::Key::ArrowDown => "ArrowDown",
        egui::Key::ArrowLeft => "ArrowLeft",
        egui::Key::ArrowRight => "ArrowRight",
        egui::Key::F1 => "F1",
        egui::Key::F2 => "F2",
        egui::Key::F3 => "F3",
        egui::Key::F4 => "F4",
        egui::Key::F5 => "F5",
        egui::Key::F6 => "F6",
        egui::Key::F7 => "F7",
        egui::Key::F8 => "F8",
        egui::Key::F9 => "F9",
        egui::Key::F10 => "F10",
        egui::Key::F11 => "F11",
        egui::Key::F12 => "F12",
        _ => return None,
    })
}

pub(super) fn egui_key_printable(key: egui::Key) -> Option<String> {
    let name = format!("{key:?}");
    if name.len() == 1 && name.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Some(name.to_ascii_lowercase());
    }
    let mapped = match name.as_str() {
        "Num0" => "0",
        "Num1" => "1",
        "Num2" => "2",
        "Num3" => "3",
        "Num4" => "4",
        "Num5" => "5",
        "Num6" => "6",
        "Num7" => "7",
        "Num8" => "8",
        "Num9" => "9",
        "Minus" => "-",
        "PlusEquals" => "=",
        "Comma" => ",",
        "Period" => ".",
        "Slash" => "/",
        "Backslash" => "\\",
        "Semicolon" => ";",
        "Quote" => "'",
        "OpenBracket" => "[",
        "CloseBracket" => "]",
        "Backtick" => "`",
        _ => return None,
    };
    Some(mapped.to_string())
}

pub(super) fn handle_remote_input(
    ui: &mut egui::Ui,
    viewer: &RemoteViewer,
    rect: egui::Rect,
    response: &egui::Response,
    frame_size: (u32, u32),
) {
    if !viewer.input_enabled || frame_size.0 == 0 || frame_size.1 == 0 {
        return;
    }
    let map = |pos: egui::Pos2| -> (i32, i32) {
        let x = ((pos.x - rect.min.x) / rect.width().max(1.0)).clamp(0.0, 1.0)
            * frame_size.0 as f32;
        let y = ((pos.y - rect.min.y) / rect.height().max(1.0)).clamp(0.0, 1.0)
            * frame_size.1 as f32;
        (x.round() as i32, y.round() as i32)
    };
    let canvas_id = ui.make_persistent_id("remote_canvas");
    let has_focus = ui.memory(|m| m.has_focus(canvas_id));
    let hovered = response.hovered();
    let events = ui.input(|i| i.events.clone());
    let mut out: Vec<RemoteInputEvent> = Vec::new();
    for event in events {
        match event {
            egui::Event::PointerMoved(pos) => {
                if rect.contains(pos) {
                    let (x, y) = map(pos);
                    let mut ev = input_event(RemoteInputKind::MouseMove);
                    ev.x = x;
                    ev.y = y;
                    out.push(ev);
                }
            }
            egui::Event::PointerButton {
                pos,
                button,
                pressed,
                ..
            } => {
                if rect.contains(pos) || response.is_pointer_button_down_on() {
                    let (x, y) = map(pos);
                    let code = match button {
                        egui::PointerButton::Primary => 0,
                        egui::PointerButton::Middle => 1,
                        egui::PointerButton::Secondary => 2,
                        _ => 0,
                    };
                    let kind = if pressed {
                        RemoteInputKind::MouseDown
                    } else {
                        RemoteInputKind::MouseUp
                    };
                    let mut ev = input_event(kind);
                    ev.x = x;
                    ev.y = y;
                    ev.button = code;
                    out.push(ev);
                }
            }
            egui::Event::MouseWheel { unit, delta, .. } => {
                if hovered {
                    let factor = match unit {
                        egui::MouseWheelUnit::Point => 0.05,
                        egui::MouseWheelUnit::Line => 1.0,
                        egui::MouseWheelUnit::Page => 8.0,
                    };
                    let dy = (delta.y * factor).round() as i32;
                    let dx = (delta.x * factor).round() as i32;
                    if dy != 0 || dx != 0 {
                        let mut ev = input_event(RemoteInputKind::MouseWheel);
                        ev.delta_x = dx;
                        ev.delta_y = dy;
                        out.push(ev);
                    }
                }
            }
            egui::Event::Key {
                key,
                pressed,
                modifiers,
                ..
            } => {
                if !has_focus {
                    continue;
                }
                let mask = modifier_mask(&modifiers);
                if let Some(name) = egui_key_special(key) {
                    let kind = if pressed {
                        RemoteInputKind::KeyDown
                    } else {
                        RemoteInputKind::KeyUp
                    };
                    let mut ev = input_event(kind);
                    ev.key = name.to_string();
                    ev.modifiers = mask;
                    out.push(ev);
                } else if mask & (2 | 4 | 8) != 0 {
                    if let Some(name) = egui_key_printable(key) {
                        let kind = if pressed {
                            RemoteInputKind::KeyDown
                        } else {
                            RemoteInputKind::KeyUp
                        };
                        let mut ev = input_event(kind);
                        ev.key = name;
                        ev.modifiers = mask;
                        out.push(ev);
                    }
                }
            }
            egui::Event::Text(text) => {
                if has_focus && !text.is_empty() {
                    let mut ev = input_event(RemoteInputKind::Text);
                    ev.text = text;
                    out.push(ev);
                }
            }
            _ => {}
        }
    }
    for ev in out {
        viewer.send(ev);
    }
}

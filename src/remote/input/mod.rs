//! 远程桌面输入注入 / Remote desktop input injection
//!
//! 移植 RustDesk enigo 的平台实现（macOS CoreGraphics / Windows SendInput），
//! 提供鼠标、特殊键与 Unicode 文本注入，供 Agent 执行 Master 下发的输入事件

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod win;

#[cfg(target_os = "macos")]
pub use macos::Enigo;
#[cfg(target_os = "windows")]
pub use win::Enigo;

/// 输入注入结果类型
pub type ResultType = std::result::Result<(), Box<dyn std::error::Error>>;

/// 限频日志宏：保留 RustDesk 调用点语义，避免高频重复输出
#[macro_export]
macro_rules! throttled_log {
    ($interval:expr, $level:ident, $($arg:tt)*) => {{
        let _ = $interval;
        log::$level!($($arg)*);
    }};
}

/// 鼠标按键
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    Back,
    Forward,
}

/// 键盘按键
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    Alt,
    Backspace,
    CapsLock,
    Command,
    Control,
    Delete,
    DownArrow,
    End,
    Escape,
    F1,
    F10,
    F11,
    F12,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    Home,
    LeftArrow,
    Meta,
    Option,
    PageDown,
    PageUp,
    Return,
    RightArrow,
    Shift,
    Space,
    Super,
    Tab,
    UpArrow,
    Windows,
    Numpad0,
    Numpad1,
    Numpad2,
    Numpad3,
    Numpad4,
    Numpad5,
    Numpad6,
    Numpad7,
    Numpad8,
    Numpad9,
    Cancel,
    Clear,
    Pause,
    Kana,
    Hangul,
    Junja,
    Final,
    Hanja,
    Kanji,
    Convert,
    Select,
    Print,
    Execute,
    Snapshot,
    Insert,
    Help,
    Sleep,
    Separator,
    VolumeUp,
    VolumeDown,
    Mute,
    Scroll,
    NumLock,
    RWin,
    Apps,
    Multiply,
    Add,
    Subtract,
    Decimal,
    Divide,
    Equals,
    NumpadEnter,
    RightShift,
    RightControl,
    RightAlt,
    Layout(char),
    Raw(u16),
}

/// 鼠标控制接口
pub trait MouseControllable {
    fn as_any(&self) -> &dyn std::any::Any;
    fn as_mut_any(&mut self) -> &mut dyn std::any::Any;
    fn mouse_move_to(&mut self, x: i32, y: i32);
    fn mouse_move_relative(&mut self, x: i32, y: i32);
    fn mouse_down(&mut self, button: MouseButton) -> ResultType;
    fn mouse_up(&mut self, button: MouseButton);
    fn mouse_click(&mut self, button: MouseButton);
    fn mouse_scroll_x(&mut self, length: i32);
    fn mouse_scroll_y(&mut self, length: i32);
}

/// 键盘控制接口
pub trait KeyboardControllable {
    fn as_any(&self) -> &dyn std::any::Any;
    fn as_mut_any(&mut self) -> &mut dyn std::any::Any;
    fn key_sequence(&mut self, sequence: &str);
    fn key_down(&mut self, key: Key) -> ResultType;
    fn key_up(&mut self, key: Key);
    fn key_click(&mut self, key: Key);
    fn get_key_state(&mut self, key: Key) -> bool;
}

/// 构造输入注入器
pub fn new_enigo() -> Enigo {
    Enigo::default()
}

//! 屏幕采集抽象 / Screen capture abstraction
//!
//! macOS 走 RustDesk quartz 的 CGDisplayStream，Windows 走 RustDesk dxgi/gdi 的 GDI 回退，
//! 统一输出 RGBA 帧供 Agent 编码与上传

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// 原始 BGRA 帧
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub bgra: Vec<u8>,
}

/// 解码后的 RGBA 帧
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// 平台采集器
pub struct ScreenCapture {
    #[cfg(target_os = "macos")]
    inner: macos::Capturer,
    #[cfg(target_os = "windows")]
    inner: windows::Capturer,
    width: u32,
    height: u32,
}

impl ScreenCapture {
    pub fn open() -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        {
            let inner = macos::Capturer::new()?;
            let width = inner.width();
            let height = inner.height();
            Ok(Self {
                inner,
                width,
                height,
            })
        }
        #[cfg(target_os = "windows")]
        {
            let inner = windows::Capturer::new()?;
            let width = inner.width();
            let height = inner.height();
            Ok(Self {
                inner,
                width,
                height,
            })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Err(format!(
                "当前平台 {} 暂不支持远程桌面采集",
                std::env::consts::OS
            ))
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// 尝试获取新帧，无新帧返回 Ok(None)
    pub fn capture(&mut self) -> Result<Option<Frame>, String> {
        #[cfg(target_os = "macos")]
        {
            let Some(raw) = self.inner.poll() else {
                return Ok(None);
            };
            Ok(Some(bgra_to_rgba(raw.width, raw.height, raw.stride, &raw.bgra)))
        }
        #[cfg(target_os = "windows")]
        {
            let Some(raw) = self.inner.poll()? else {
                return Ok(None);
            };
            Ok(Some(bgra_to_rgba(raw.width, raw.height, raw.stride, &raw.bgra)))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Err("当前平台不支持远程桌面采集".to_string())
        }
    }
}

/// 将 BGRA（可带行跨度）转换为紧凑 RGBA
pub fn bgra_to_rgba(width: u32, height: u32, stride: usize, bgra: &[u8]) -> Frame {
    let w = width as usize;
    let h = height as usize;
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        let src_off = y * stride;
        let dst_off = y * w * 4;
        if src_off + w * 4 > bgra.len() || dst_off + w * 4 > rgba.len() {
            break;
        }
        for x in 0..w {
            let s = src_off + x * 4;
            let d = dst_off + x * 4;
            rgba[d] = bgra[s + 2];
            rgba[d + 1] = bgra[s + 1];
            rgba[d + 2] = bgra[s];
            rgba[d + 3] = 0xff;
        }
    }
    Frame {
        width,
        height,
        rgba,
    }
}

/// 用 png 编码 RGBA 帧
pub fn encode_png(frame: &Frame) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, frame.width, frame.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("初始化 PNG 编码失败: {e}"))?;
        writer
            .write_image_data(&frame.rgba)
            .map_err(|e| format!("编码 PNG 失败: {e}"))?;
    }
    Ok(out)
}

//! 屏幕采集抽象 / Screen capture abstraction
//!
//! macOS 走 RustDesk quartz 的 CGDisplayStream，Windows 走 RustDesk dxgi/gdi 的 GDI 回退，
//! 统一输出 RGBA 帧供 Agent 编码与上传

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// 采集分辨率长边上限：CGDisplayStream 在 GPU 侧缩放，降低编码与传输开销
pub const MAX_CAPTURE_LONG_EDGE: u32 = 1920;

/// 默认 JPEG 质量：兼顾文字清晰度与编码速度
pub const DEFAULT_JPEG_QUALITY: u8 = 82;

/// 显示器几何信息：logical 为输入坐标空间（点），pixel 为物理像素
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureGeometry {
    pub logical_width: u32,
    pub logical_height: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
}

/// 按长边上限等比缩放采集输出尺寸
pub fn fit_capture_size(pixel_width: u32, pixel_height: u32) -> (u32, u32) {
    let width = pixel_width.max(1);
    let height = pixel_height.max(1);
    let long_edge = width.max(height);
    if long_edge <= MAX_CAPTURE_LONG_EDGE {
        return (width, height);
    }
    let scale = MAX_CAPTURE_LONG_EDGE as f64 / long_edge as f64;
    let out_width = ((width as f64 * scale).round() as u32).max(1);
    let out_height = ((height as f64 * scale).round() as u32).max(1);
    (out_width, out_height)
}

/// 探测主显示器几何信息，用于采集尺寸与输入坐标换算
pub fn probe_geometry() -> Result<CaptureGeometry, String> {
    #[cfg(target_os = "macos")]
    {
        Ok(macos::probe_geometry())
    }
    #[cfg(target_os = "windows")]
    {
        windows::probe_geometry()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err(format!(
            "当前平台 {} 暂不支持远程桌面采集",
            std::env::consts::OS
        ))
    }
}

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
    /// 打开采集器，fps 作为采集节流上限传入平台流
    pub fn open(fps: u32) -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        {
            let inner = macos::Capturer::new(fps)?;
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
            let _ = fps;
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
            let _ = fps;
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
    let row_bytes = w * 4;
    let mut rgba = vec![0u8; w * h * 4];
    if w == 0 || h == 0 || stride < row_bytes {
        return Frame {
            width,
            height,
            rgba,
        };
    }
    for y in 0..h {
        let src_off = y * stride;
        let dst_off = y * row_bytes;
        if src_off + row_bytes > bgra.len() || dst_off + row_bytes > rgba.len() {
            break;
        }
        let src = &bgra[src_off..src_off + row_bytes];
        let dst = &mut rgba[dst_off..dst_off + row_bytes];
        for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
            d[3] = 0xff;
        }
    }
    Frame {
        width,
        height,
        rgba,
    }
}

/// 用 JPEG 编码 RGBA 帧：比 PNG 快一个数量级，适合实时画面
pub fn encode_jpeg(frame: &Frame, quality: u8) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut out, quality.clamp(1, 100));
    encoder.set_sampling_factor(jpeg_encoder::SamplingFactor::F_2_2);
    encoder
        .encode(
            &frame.rgba,
            frame.width as u16,
            frame.height as u16,
            jpeg_encoder::ColorType::Rgba,
        )
        .map_err(|e| format!("编码 JPEG 失败: {e}"))?;
    Ok(out)
}

/// 用 png 编码 RGBA 帧（演示媒体等静态场景使用）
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_capture_size_caps_long_edge() {
        assert_eq!(fit_capture_size(1920, 1080), (1920, 1080));
        assert_eq!(fit_capture_size(3024, 1964), (1920, 1247));
        assert_eq!(fit_capture_size(1280, 800), (1280, 800));
    }

    #[test]
    fn bgra_to_rgba_respects_stride_padding() {
        // 2x1 图像，stride 比行宽多 4 字节填充
        let bgra = vec![
            1, 2, 3, 255, 4, 5, 6, 255, // 第一行
            0, 0, 0, 0, // 填充
        ];
        let frame = bgra_to_rgba(2, 1, 12, &bgra);
        assert_eq!(frame.rgba, vec![3, 2, 1, 255, 6, 5, 4, 255]);
    }

    #[test]
    fn encode_jpeg_produces_soi_marker() {
        let frame = Frame {
            width: 4,
            height: 4,
            rgba: vec![128; 4 * 4 * 4],
        };
        let data = encode_jpeg(&frame, 80).unwrap();
        assert!(data.starts_with(&[0xff, 0xd8, 0xff]));
    }
}

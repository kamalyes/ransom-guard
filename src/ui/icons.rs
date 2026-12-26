//! 应用图标读取 / App icon loading

#[allow(unused_imports)]
use crate::ui::*;

/// 读取 .app 的 Info.plist 找出图标文件，回退到 Resources 下任意 .icns
#[cfg(target_os = "macos")]
pub(in crate::ui) fn bundle_icon_path(app: &std::path::Path) -> Option<std::path::PathBuf> {
    let resources = app.join("Contents/Resources");
    if let Ok(text) = std::fs::read_to_string(app.join("Contents/Info.plist")) {
        if let Some(name) = plist_string_value(&text, "CFBundleIconFile") {
            let mut path = resources.join(&name);
            if path.extension().is_none() {
                path.set_extension("icns");
            }
            if path.exists() {
                return Some(path);
            }
        }
    }
    std::fs::read_dir(resources)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().map(|e| e == "icns").unwrap_or(false))
}

/// 从 plist 文本中取出指定 key 的 string 值
#[cfg(target_os = "macos")]
pub(in crate::ui) fn plist_string_value(text: &str, key: &str) -> Option<String> {
    let marker = format!("<key>{key}</key>");
    let start = text.find(&marker)? + marker.len();
    let rest = &text[start..];
    let s = rest.find("<string>")? + "<string>".len();
    let e = rest[s..].find("</string>")?;
    let value = rest[s..s + e].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// 把 .icns 转成 32px PNG（`sips` 为系统自带工具，只在该进程首次出现时调用一次）
#[cfg(target_os = "macos")]
pub(in crate::ui) fn icns_to_png(icns: &std::path::Path) -> Option<Vec<u8>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let out = std::env::temp_dir().join(format!(
        "rg-icon-{}-{}.png",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let status = std::process::Command::new("/usr/bin/sips")
        .args(["-s", "format", "png", "-Z", "32"])
        .arg(icns)
        .arg("--out")
        .arg(&out)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    if !status.success() {
        let _ = std::fs::remove_file(&out);
        return None;
    }
    let bytes = std::fs::read(&out).ok();
    let _ = std::fs::remove_file(&out);
    bytes
}

/// PNG 字节解码为 egui 纹理图像（仅支持 RGB / RGBA）
#[cfg(target_os = "macos")]
pub(in crate::ui) fn png_to_color_image(bytes: &[u8]) -> Option<egui::ColorImage> {
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let data = &buf[..info.buffer_size()];
    let mut pixels = Vec::with_capacity((info.width * info.height) as usize);
    match info.color_type {
        png::ColorType::Rgba => {
            for c in data.chunks_exact(4) {
                pixels.push(Color32::from_rgba_unmultiplied(c[0], c[1], c[2], c[3]));
            }
        }
        png::ColorType::Rgb => {
            for c in data.chunks_exact(3) {
                pixels.push(Color32::from_rgb(c[0], c[1], c[2]));
            }
        }
        _ => return None,
    }
    Some(egui::ColorImage {
        size: [info.width as usize, info.height as usize],
        pixels,
    })
}

/// 加载并注册一个 .app 图标纹理（在后台线程调用）
#[cfg(target_os = "macos")]
pub(in crate::ui) fn load_app_icon(ctx: &egui::Context, app: &std::path::Path) -> Option<egui::TextureHandle> {
    let icns = bundle_icon_path(app)?;
    let png = icns_to_png(&icns)?;
    let image = png_to_color_image(&png)?;
    Some(ctx.load_texture(
        format!("proc-icon:{}", app.display()),
        image,
        egui::TextureOptions::LINEAR,
    ))
}

#[cfg(not(target_os = "macos"))]
pub(in crate::ui) fn load_app_icon(_ctx: &egui::Context, _app: &std::path::Path) -> Option<egui::TextureHandle> {
    None
}

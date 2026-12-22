use super::ffi::*;
use crate::remote::capture::CaptureGeometry;

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
#[repr(C)]
pub struct Display(u32);

#[allow(dead_code)]
impl Display {
    pub fn primary() -> Display {
        Display(unsafe { CGMainDisplayID() })
    }

    pub fn online() -> Result<Vec<Display>, CGError> {
        unsafe {
            let mut arr: [u32; 16] = [0; 16];
            let mut len: u32 = 0;

            match CGGetOnlineDisplayList(16, arr.as_mut_ptr(), &mut len) {
                CGError::Success => (),
                x => return Err(x),
            }

            let mut res = Vec::with_capacity(16);
            for i in 0..len as usize {
                res.push(Display(*arr.get_unchecked(i)));
            }
            Ok(res)
        }
    }

    pub fn id(self) -> u32 {
        self.0
    }

    pub fn width(self) -> usize {
        unsafe { CGDisplayPixelsWide(self.0) }
    }

    pub fn height(self) -> usize {
        unsafe { CGDisplayPixelsHigh(self.0) }
    }

    pub fn is_builtin(self) -> bool {
        unsafe { CGDisplayIsBuiltin(self.0) != 0 }
    }

    pub fn is_primary(self) -> bool {
        unsafe { CGDisplayIsMain(self.0) != 0 }
    }

    pub fn is_active(self) -> bool {
        unsafe { CGDisplayIsActive(self.0) != 0 }
    }

    pub fn is_online(self) -> bool {
        unsafe { CGDisplayIsOnline(self.0) != 0 }
    }

    /// 逻辑分辨率（点）与物理分辨率（像素）的缩放比例，Retina 为 2.0
    pub fn scale(self) -> f64 {
        unsafe {
            let mode = CGDisplayCopyDisplayMode(self.0);
            if mode.is_null() {
                return 1.0;
            }
            let width = CGDisplayModeGetWidth(mode);
            let pixel_width = CGDisplayModeGetPixelWidth(mode);
            CGDisplayModeRelease(mode);
            if width > 0 && pixel_width > 0 {
                pixel_width as f64 / width as f64
            } else {
                1.0
            }
        }
    }

    /// 采集几何信息：CGDisplayPixelsWide/High 返回点，CGDisplayModeGetPixel* 返回物理像素
    pub fn geometry(self) -> CaptureGeometry {
        let logical_width = self.width().max(1) as u32;
        let logical_height = self.height().max(1) as u32;
        let mut pixel_width = 0usize;
        let mut pixel_height = 0usize;
        unsafe {
            let mode = CGDisplayCopyDisplayMode(self.0);
            if !mode.is_null() {
                pixel_width = CGDisplayModeGetPixelWidth(mode);
                pixel_height = CGDisplayModeGetPixelHeight(mode);
                CGDisplayModeRelease(mode);
            }
        }
        if pixel_width == 0 || pixel_height == 0 {
            let scale = self.scale();
            pixel_width = (logical_width as f64 * scale).round() as usize;
            pixel_height = (logical_height as f64 * scale).round() as usize;
        }
        CaptureGeometry {
            logical_width,
            logical_height,
            pixel_width: pixel_width.max(logical_width as usize) as u32,
            pixel_height: pixel_height.max(logical_height as usize) as u32,
        }
    }

    pub fn bounds(self) -> CGRect {
        unsafe { CGDisplayBounds(self.0) }
    }
}

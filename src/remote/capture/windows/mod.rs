//! Windows 屏幕采集：移植 RustDesk scrap dxgi/gdi 的 GDI 回退实现
//! [EN] Windows screen capture ported from RustDesk scrap dxgi/gdi GDI fallback

use std::mem::size_of;
use std::ptr::null_mut;

use winapi::shared::windef::{HBITMAP, HDC};
use winapi::um::wingdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits,
    SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HGDI_ERROR,
    RGBQUAD, SRCCOPY,
};
use winapi::um::winuser::{GetDC, GetSystemMetrics, ReleaseDC, SM_CXSCREEN, SM_CYSCREEN};

use super::{CaptureGeometry, RawFrame};

/// Windows 采集坐标与屏幕坐标一致，无 Retina 缩放
pub fn probe_geometry() -> Result<CaptureGeometry, String> {
    unsafe {
        let width = GetSystemMetrics(SM_CXSCREEN);
        let height = GetSystemMetrics(SM_CYSCREEN);
        if width <= 0 || height <= 0 {
            return Err("无法获取主屏幕尺寸".to_string());
        }
        Ok(CaptureGeometry {
            logical_width: width as u32,
            logical_height: height as u32,
            pixel_width: width as u32,
            pixel_height: height as u32,
        })
    }
}

pub struct Capturer {
    screen_dc: HDC,
    dc: HDC,
    bmp: HBITMAP,
    width: u32,
    height: u32,
    buf: Vec<u8>,
}

unsafe impl Send for Capturer {}

impl Capturer {
    pub fn new() -> Result<Self, String> {
        unsafe {
            let width = GetSystemMetrics(SM_CXSCREEN);
            let height = GetSystemMetrics(SM_CYSCREEN);
            if width <= 0 || height <= 0 {
                return Err("无法获取主屏幕尺寸".to_string());
            }
            let screen_dc = GetDC(null_mut());
            if screen_dc.is_null() {
                return Err("获取屏幕设备上下文失败".to_string());
            }
            let dc = CreateCompatibleDC(screen_dc);
            if dc.is_null() {
                ReleaseDC(null_mut(), screen_dc);
                return Err("创建兼容设备上下文失败".to_string());
            }
            let bmp = CreateCompatibleBitmap(screen_dc, width, height);
            if bmp.is_null() {
                DeleteDC(dc);
                ReleaseDC(null_mut(), screen_dc);
                return Err("创建屏幕位图失败".to_string());
            }
            let old = SelectObject(dc, bmp as _);
            if old.is_null() || old == HGDI_ERROR {
                DeleteObject(bmp as _);
                DeleteDC(dc);
                ReleaseDC(null_mut(), screen_dc);
                return Err("选择屏幕位图失败".to_string());
            }
            Ok(Self {
                screen_dc,
                dc,
                bmp,
                width: width as u32,
                height: height as u32,
                buf: vec![0u8; width as usize * height as usize * 4],
            })
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn poll(&mut self) -> Result<Option<RawFrame>, String> {
        unsafe {
            let ok = BitBlt(
                self.dc,
                0,
                0,
                self.width as i32,
                self.height as i32,
                self.screen_dc,
                0,
                0,
                SRCCOPY | CAPTUREBLT,
            );
            if ok == 0 {
                return Err("复制屏幕到缓冲区失败".to_string());
            }
            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = self.width as i32;
            // 负高度获取 top-down 行序
            bmi.bmiHeader.biHeight = -(self.height as i32);
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            bmi.bmiHeader.biSizeImage = self.buf.len() as u32;
            bmi.bmiColors = [RGBQUAD {
                rgbBlue: 0,
                rgbGreen: 0,
                rgbRed: 0,
                rgbReserved: 0,
            }];
            let lines = GetDIBits(
                self.dc,
                self.bmp,
                0,
                self.height,
                self.buf.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            );
            if lines == 0 {
                return Err("读取屏幕位图失败".to_string());
            }
            Ok(Some(RawFrame {
                width: self.width,
                height: self.height,
                stride: self.width as usize * 4,
                bgra: self.buf.clone(),
            }))
        }
    }
}

impl Drop for Capturer {
    fn drop(&mut self) {
        unsafe {
            DeleteObject(self.bmp as _);
            DeleteDC(self.dc);
            ReleaseDC(null_mut(), self.screen_dc);
        }
    }
}

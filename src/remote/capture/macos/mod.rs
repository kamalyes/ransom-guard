//! macOS 屏幕采集：移植 RustDesk scrap 的 CGDisplayStream + IOSurface 实现
//! [EN] macOS screen capture ported from RustDesk scrap CGDisplayStream + IOSurface

mod config;
mod display;
mod ffi;

use std::os::raw::c_void;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use block::ConcreteBlock;

use config::Config;
use display::Display;
use ffi::*;

use super::{fit_capture_size, CaptureGeometry, RawFrame};

pub struct Capturer {
    stream: CGDisplayStreamRef,
    queue: DispatchQueue,
    _handler: FrameAvailableHandler,
    slot: Arc<Mutex<Option<RawFrame>>>,
    width: u32,
    height: u32,
}

pub fn probe_geometry() -> CaptureGeometry {
    Display::primary().geometry()
}

/// 从 IOSurface 读取真实宽高与行跨度，避免 Retina/对齐差异导致画面斜切花屏
unsafe fn copy_locked_surface(surface: IOSurfaceRef) -> Option<RawFrame> {
    let width = IOSurfaceGetWidthOfPlane(surface, 0);
    let height = IOSurfaceGetHeightOfPlane(surface, 0);
    if width == 0 || height == 0 {
        return None;
    }
    let stride = IOSurfaceGetBytesPerRowOfPlane(surface, 0);
    let min_stride = width.checked_mul(4)?;
    if stride < min_stride {
        return None;
    }
    let mut base = IOSurfaceGetBaseAddressOfPlane(surface, 0);
    if base.is_null() {
        base = IOSurfaceGetBaseAddress(surface);
    }
    if base.is_null() {
        return None;
    }
    let len = stride.checked_mul(height)?;
    let alloc = IOSurfaceGetAllocSize(surface);
    if alloc > 0 && len > alloc {
        return None;
    }
    let mut bgra = vec![0u8; len];
    std::ptr::copy_nonoverlapping(base as *const u8, bgra.as_mut_ptr(), len);
    Some(RawFrame {
        width: width as u32,
        height: height as u32,
        stride,
        bgra,
    })
}

unsafe fn copy_surface(surface: IOSurfaceRef) -> Option<RawFrame> {
    if surface.is_null() {
        return None;
    }
    CFRetain(surface as *const c_void);
    IOSurfaceIncrementUseCount(surface);
    let frame = if IOSurfaceLock(surface, SURFACE_LOCK_READ_ONLY, std::ptr::null_mut()) == 0 {
        let frame = copy_locked_surface(surface);
        IOSurfaceUnlock(surface, SURFACE_LOCK_READ_ONLY, std::ptr::null_mut());
        frame
    } else {
        None
    };
    IOSurfaceDecrementUseCount(surface);
    CFRelease(surface as *const c_void);
    frame
}

impl Capturer {
    /// 打开主显示器采集流，按物理像素采集并按长边上限缩放
    pub fn new(fps: u32) -> Result<Self, String> {
        let display = Display::primary();
        let geometry = display.geometry();
        let (width, height) = fit_capture_size(geometry.pixel_width, geometry.pixel_height);
        if width == 0 || height == 0 {
            return Err("无法获取主显示器尺寸".to_string());
        }
        let slot: Arc<Mutex<Option<RawFrame>>> = Arc::new(Mutex::new(None));
        let slot_cb = slot.clone();
        let handler: FrameAvailableHandler = ConcreteBlock::new(
            move |status: CGDisplayStreamFrameStatus,
                  _time: u64,
                  surface: IOSurfaceRef,
                  _update: CGDisplayStreamUpdateRef| {
                if matches!(status, CGDisplayStreamFrameStatus::FrameComplete) && !surface.is_null() {
                    if let Some(frame) = unsafe { copy_surface(surface) } {
                        if let Ok(mut guard) = slot_cb.lock() {
                            *guard = Some(frame);
                        }
                    }
                }
            },
        )
        .copy();
        let queue = unsafe {
            dispatch_queue_create(
                b"ransomguard.remote\0".as_ptr() as *const i8,
                std::ptr::null_mut(),
            )
        };
        let stream = unsafe {
            let cfg = Config {
                cursor: true,
                letterbox: true,
                throttle: 1.0 / fps.max(1) as f64,
                queue_length: 3,
            }
            .build();
            let s = CGDisplayStreamCreateWithDispatchQueue(
                display.id(),
                width as usize,
                height as usize,
                PixelFormat::Argb8888,
                cfg,
                queue,
                &*handler as *const _ as CGDisplayStreamFrameAvailableHandler,
            );
            CFRelease(cfg as *const c_void);
            s
        };
        if stream.is_null() {
            unsafe {
                dispatch_release(queue);
            }
            return Err("创建屏幕采集流失败，请检查屏幕录制权限".to_string());
        }
        match unsafe { CGDisplayStreamStart(stream) } {
            CGError::Success => Ok(Self {
                stream,
                queue,
                _handler: handler,
                slot,
                width,
                height,
            }),
            x => {
                unsafe {
                    CFRelease(stream as *const c_void);
                    dispatch_release(queue);
                }
                Err(format!("启动屏幕采集失败: {x:?}"))
            }
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// 取出回调线程写入的最新帧，无新帧返回 None
    pub fn poll(&mut self) -> Option<RawFrame> {
        self.slot.lock().ok().and_then(|mut g| g.take())
    }
}

impl Drop for Capturer {
    fn drop(&mut self) {
        unsafe {
            let _ = CGDisplayStreamStop(self.stream);
            std::thread::sleep(Duration::from_millis(30));
            CFRelease(self.stream as *const c_void);
            dispatch_release(self.queue);
        }
    }
}

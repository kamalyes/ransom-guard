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

use super::RawFrame;

pub struct Capturer {
    stream: CGDisplayStreamRef,
    queue: DispatchQueue,
    _handler: FrameAvailableHandler,
    slot: Arc<Mutex<Option<RawFrame>>>,
    width: u32,
    height: u32,
}

unsafe fn copy_surface(surface: IOSurfaceRef, width: u32, height: u32) -> Option<RawFrame> {
    CFRetain(surface as *const c_void);
    IOSurfaceIncrementUseCount(surface);
    if IOSurfaceLock(surface, SURFACE_LOCK_READ_ONLY, std::ptr::null_mut()) != 0 {
        IOSurfaceDecrementUseCount(surface);
        CFRelease(surface as *const c_void);
        return None;
    }
    let plane = IOSurfaceGetBaseAddressOfPlane(surface, 0);
    let stride = IOSurfaceGetBytesPerRowOfPlane(surface, 0);
    let min_stride = (width as usize).saturating_mul(4);
    if plane.is_null() || stride < min_stride {
        IOSurfaceUnlock(surface, SURFACE_LOCK_READ_ONLY, std::ptr::null_mut());
        IOSurfaceDecrementUseCount(surface);
        CFRelease(surface as *const c_void);
        return None;
    }
    let len = stride.saturating_mul(height as usize);
    let mut bgra = vec![0u8; len];
    std::ptr::copy_nonoverlapping(plane as *const u8, bgra.as_mut_ptr(), len);
    IOSurfaceUnlock(surface, SURFACE_LOCK_READ_ONLY, std::ptr::null_mut());
    IOSurfaceDecrementUseCount(surface);
    CFRelease(surface as *const c_void);
    Some(RawFrame {
        width,
        height,
        stride,
        bgra,
    })
}

impl Capturer {
    pub fn new() -> Result<Self, String> {
        let display = Display::primary();
        let width = display.width();
        let height = display.height();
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
                    if let Some(frame) = unsafe { copy_surface(surface, width as u32, height as u32) } {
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
                letterbox: false,
                throttle: 0.0,
                queue_length: 3,
            }
            .build();
            let s = CGDisplayStreamCreateWithDispatchQueue(
                display.id(),
                width,
                height,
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
                width: width as u32,
                height: height as u32,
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

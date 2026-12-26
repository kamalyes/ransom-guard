//! RansomGuard 共享库入口 / Shared library entry
//!
//! 各运行角色（Standalone/Panel、Agent、Master、Control）复用同一套本地引擎与协议定义

#[cfg(target_os = "macos")]
#[macro_use]
extern crate objc;

pub mod agent;
pub mod app;
pub mod config;
pub mod controlapi;
pub mod domain;
pub mod engine;
pub mod master;
pub mod platform;
pub mod remote;
pub mod security;
pub mod services;
pub mod tunnel;
pub mod ui;
pub mod util;

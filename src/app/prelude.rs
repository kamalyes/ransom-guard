//! 应用层公共导入 / Shared imports for the app layer
#![allow(unused_imports)]

pub(crate) use std::path::PathBuf;
pub(crate) use std::sync::{Arc, Mutex};
pub(crate) use std::thread;
pub(crate) use std::time::Duration;

pub(crate) use crate::app::args::{arg_or_env, flag_value};
pub(crate) use crate::config::{config_dir, lock_path};
pub(crate) use crate::services::audit::{append_audit, canary_trace_to_json, verify_audit_log};
pub(crate) use crate::engine::respond::bouncer;
pub(crate) use crate::engine::recovery::backup;
pub(crate) use crate::engine::sensors::collect;
pub(crate) use crate::engine::detect;
pub(crate) use crate::engine::detect::dllhijack;
pub(crate) use crate::engine::sensors::esf;
pub(crate) use crate::engine::sensors::esf_native;
pub(crate) use crate::engine::detect::family;
pub(crate) use crate::engine::detect::hunt;
pub(crate) use crate::services::intel;
pub(crate) use crate::engine::scan::intel_scan;
pub(crate) use crate::engine::recovery::keystream;
pub(crate) use crate::services::license;
pub(crate) use crate::engine::scan::memscan;
pub(crate) use crate::services::patch;
pub(crate) use crate::engine::respond::remediate;
pub(crate) use crate::engine::recovery::rescue;
pub(crate) use crate::engine::scan::sandbox;
pub(crate) use crate::services::selfprotect;
pub(crate) use crate::engine::sensors::sysaudit;
pub(crate) use crate::services::trial;
pub(crate) use crate::services::update;
pub(crate) use crate::engine::recovery::vault;
pub(crate) use crate::engine::scan::virusdb;
pub(crate) use crate::engine::sensors::watch;
pub(crate) use crate::domain::*;
pub(crate) use crate::{platform, ui};

pub(crate) use crate::engine::state::Shared;
pub(crate) use super::flags::Flags;
pub(crate) use super::instance::{acquire_instance_lock, InstanceLock};
pub(crate) use super::{AppResult, Ctx, Flow};

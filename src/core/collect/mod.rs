//! 采集领域 / Collection domain

pub mod demo;
pub mod offline;
pub mod service;
pub mod snapshot;

pub use offline::{write_offline_bundle, OfflineBundle};
pub use service::collect_snapshot;

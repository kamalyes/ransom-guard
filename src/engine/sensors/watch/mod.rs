//! 文件系统实时监控 / Real-time filesystem monitoring

pub mod behavior_feed;
pub mod benign;
pub mod burst;
pub mod canary;
pub mod filters;
pub mod manager;
pub mod persistence;

pub use manager::start;

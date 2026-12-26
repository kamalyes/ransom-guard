//! 终端防护引擎：采集 → 判定 → 处置 → 查杀 → 恢复
//! Endpoint protection engine: sensors → detect → respond → scan → recovery
pub mod detect;
pub mod recovery;
pub mod respond;
pub mod scan;
pub mod sensors;
pub mod state;

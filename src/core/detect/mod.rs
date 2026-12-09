//! 检测领域 / Detection domain

pub mod engine;
pub mod posture;
pub mod posture_policy;
pub mod registry;
pub mod rules_activity;
pub mod rules_command;
pub mod rules_network;
pub mod rules_persistence;
pub mod rules_process;
pub mod rules_signature;
pub mod scenario;
pub mod schema;
pub mod signature_policy;

pub use engine::evaluate;

//! 领域层：纯数据类型、常量与协议结构，不做 IO、不持锁 / Domain types, constants and protocol
//!
//! 一实体/属性一文件；调用方通过 `crate::domain::*` 使用

pub mod activity;
pub mod alert;
pub mod backup;
pub mod behavior;
pub mod canary;
pub mod check;
pub mod code_sig;
pub mod constants;
pub mod connection;
pub mod decision;
pub mod dllhijack;
pub mod event;
pub mod family;
pub mod flow;
pub mod keys;
pub mod keystream;
pub mod offline;
pub mod patch;
pub mod process;
pub mod protocol;
pub mod recover;
pub mod rescue;
pub mod risk;
pub mod service;
pub mod settings;
pub mod severity;
pub mod snapshot;
pub mod sysaudit;
pub mod vault;
pub mod virus_db;

pub use activity::ProcActivity;
pub use alert::Alert;
pub use backup::{BackupReport, CloudHint, SnapshotItem};
pub use behavior::{BehaviorFinding, OpenFile, ProcBehavior, ProcEvent};
pub use canary::CanaryInfo;
pub use check::{BrowserExtension, BrowserStartPage, CheckItem, HostsEntry, KeyboardTap, SystemPosture};
pub use code_sig::CodeSignature;
pub use connection::ConnInfo;
pub use decision::Decision;
pub use dllhijack::{DllFinding, DllHijackReport};
pub use event::EventInfo;
pub use family::{FamilyCandidate, FamilyReport, NoteEvidence};
pub use flow::{FlowChain, FlowEdge, FlowKind, FlowNode};
pub use keys::KeyFinding;
pub use keystream::{EcbHit, EcbStat, IvHit, KnownPlainAnalysis, ReuseHit};
pub use patch::{PatchInstall, PatchScan, PatchStatus};
pub use process::ProcInfo;
pub use recover::{CipherOp, RecoveryLayer, RecoveryResult};
pub use rescue::{
    EncryptedRange, IndicatorHit, IndicatorReport, RescueDecryptReport, RescueFooterReport,
    RescueKeyCandidate, RescueKeyScanReport, SealReport, SealVerifyReport,
};
pub use risk::refresh_risk;
pub use service::ServiceInfo;
pub use settings::Settings;
pub use severity::Severity;
pub use virus_db::{VirusDb, VirusHashEntry, VirusHit, VirusRule};
pub use snapshot::Snapshot;
pub use sysaudit::{AuditSession, SysAuditReport};
pub use vault::{VaultService, VaultServiceState};

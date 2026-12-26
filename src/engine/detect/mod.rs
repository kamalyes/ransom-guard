//! 检测领域 / Detection domain
pub mod arp_spoof;
pub mod attribution;
pub mod autoruns;
pub mod profiles;
pub mod behavior;
pub mod correlate;
pub mod cred_theft;
pub mod miner;
pub mod dllhijack;
pub mod family;
pub mod hosts;
pub mod hunt;

pub mod engine;
pub mod file_probe;
pub mod posture;
pub mod posture_policy;
pub mod ransom_behavior;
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
pub mod unix_access;
pub mod wifi;
pub mod netconf;
pub mod browser_ext;
pub mod browser_hijack;
pub mod clipboard;
pub mod av_tamper;
pub mod bruteforce;
pub mod autostart;
pub mod dns_threat;
pub mod sensor_use;
pub mod badusb;
pub mod honeyport;
pub mod startup_watch;
pub mod byovd;
pub mod ps_decode;
pub mod baseline;
pub mod tcc;
pub mod dyld_inject;
pub mod masquerade;
pub mod exfil;
pub mod snapshot_watch;
pub mod log_clear;
pub mod heredoc;
pub mod recon;
pub mod hit;
pub mod backdoor;
pub mod server_exploit;
pub mod lolbin;
pub mod stealer;
pub mod net_anomaly;
pub mod reverse_shell;

pub use engine::{evaluate, evaluate_spawn};

/// 单次规则热加载结果 / Result of a rule hot-reload pass
#[derive(Clone, Debug, Default)]
pub struct RulesReloadSummary {
    pub command_rules: usize,
    pub posture_rules: usize,
    pub signature_rules: usize,
    pub errors: Vec<String>,
}

impl RulesReloadSummary {
    pub fn total_rules(&self) -> usize {
        self.command_rules + self.posture_rules + self.signature_rules
    }
}

/// 强制重新加载全部外置规则与策略
pub fn reload_rules() -> RulesReloadSummary {
    let mut summary = RulesReloadSummary::default();
    match registry::reload() {
        Ok(status) => {
            summary.command_rules = status.rules_count;
            summary.errors.extend(status.errors);
        }
        Err(e) => {
            summary.command_rules = registry::status().rules_count;
            summary.errors.push(e);
        }
    }
    match posture_policy::reload() {
        Ok(count) => {
            summary.posture_rules = count;
            summary.errors.extend(posture_policy::errors());
        }
        Err(e) => {
            summary.posture_rules = posture_policy::policy().len();
            summary.errors.push(e);
        }
    }
    match signature_policy::reload() {
        Ok(count) => {
            summary.signature_rules = count;
            summary.errors.extend(signature_policy::errors());
        }
        Err(e) => {
            summary.signature_rules = signature_policy::policy().rules.len();
            summary.errors.push(e);
        }
    }
    summary
}

/// 外置规则或策略文件变化时热加载；未变化返回 None
pub fn reload_rules_if_changed() -> Option<RulesReloadSummary> {
    let command = registry::reload_if_changed();
    let posture = posture_policy::reload_if_changed();
    let signature = signature_policy::reload_if_changed();
    if command.is_none() && posture.is_none() && signature.is_none() {
        return None;
    }
    let mut summary = RulesReloadSummary::default();
    match command {
        Some(Ok(status)) => {
            summary.command_rules = status.rules_count;
            summary.errors.extend(status.errors);
        }
        Some(Err(e)) => {
            summary.command_rules = registry::status().rules_count;
            summary.errors.push(e);
        }
        None => summary.command_rules = registry::status().rules_count,
    }
    match posture {
        Some(Ok(count)) => {
            summary.posture_rules = count;
            summary.errors.extend(posture_policy::errors());
        }
        Some(Err(e)) => {
            summary.posture_rules = posture_policy::policy().len();
            summary.errors.push(e);
        }
        None => summary.posture_rules = posture_policy::policy().len(),
    }
    match signature {
        Some(Ok(count)) => {
            summary.signature_rules = count;
            summary.errors.extend(signature_policy::errors());
        }
        Some(Err(e)) => {
            summary.signature_rules = signature_policy::policy().rules.len();
            summary.errors.push(e);
        }
        None => summary.signature_rules = signature_policy::policy().rules.len(),
    }
    Some(summary)
}

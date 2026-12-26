//! 子命令：每个文件一组相关命令，统一签名 fn(&Ctx) -> AppResult<Flow>

#[allow(unused_imports)]
use super::prelude::*;

mod audit;
mod check;
mod cleanup;
mod esf_diag;
mod evidence;
mod family_id;
mod licensing;
mod memory;
mod output;
mod patching;
mod recovery;
mod report;
mod scan;
mod threat_intel;
mod upgrade;
#[allow(unused_imports)]
pub(crate) use self::{audit::*, check::*, cleanup::*, esf_diag::*, evidence::*, family_id::*, licensing::*, memory::*, output::*, patching::*, recovery::*, report::*, scan::*, threat_intel::*, upgrade::*};

/// 构造只读诊断配置：关闭自动处置、自动取证与外发通知，避免诊断动作误杀/误封本机进程
pub(crate) fn read_only_settings(shared: &Arc<Mutex<Shared>>) -> Settings {
    let mut settings = shared.lock().unwrap().settings.clone();
    settings.auto_suspend = false;
    settings.auto_kill = false;
    settings.auto_block_ip = false;
    settings.auto_forensics = false;
    settings.notify_enabled = false;
    {
        let mut s = shared.lock().unwrap();
        s.settings = settings.clone();
    }
    settings
}

/// 打印外置规则 / 签名策略 / 自检策略的加载警告
pub(crate) fn print_rule_warnings() {
    let rules_status = detect::registry::status();
    for err in &rules_status.errors {
        eprintln!("规则加载警告: {err}");
    }
    for err in detect::signature_policy::errors() {
        eprintln!("签名策略警告: {err}");
    }
    for err in detect::posture_policy::errors() {
        eprintln!("自检策略警告: {err}");
    }
}

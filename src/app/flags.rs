//! 命令行开关：一次解析，命令与守护流程共用 / Parsed command-line flags

#[allow(unused_imports)]
use super::prelude::*;

/// 主程序的全部命令行开关（字段名与参数一一对应）
#[derive(Clone, Debug)]
pub(crate) struct Flags {
    pub(crate) demo: bool,
    pub(crate) cli_check: bool,
    pub(crate) watchdog: bool,
    pub(crate) daemon: bool,
    pub(crate) collect_mode: bool,
    pub(crate) collect_dir: Option<String>,
    pub(crate) hunt_mode: bool,
    pub(crate) hunt_query: Option<String>,
    pub(crate) esf_feed: Option<String>,
    pub(crate) esf_response: Option<String>,
    pub(crate) sync_intel: bool,
    pub(crate) scan_memory: bool,
    pub(crate) scan_pid: Option<u32>,
    pub(crate) keystream_mode: bool,
    pub(crate) ks_plain: Option<String>,
    pub(crate) ks_cipher: Option<String>,
    pub(crate) ks_dir: Option<String>,
    pub(crate) ks_skip: Option<usize>,
    pub(crate) family_mode: bool,
    pub(crate) family_dir: Option<String>,
    pub(crate) family_package: bool,
    pub(crate) backup_mode: bool,
    pub(crate) dll_mode: bool,
    pub(crate) file_scan_mode: bool,
    pub(crate) file_scan_target: Option<String>,
    pub(crate) sysaudit_mode: bool,
    pub(crate) activity_mode: bool,
    pub(crate) canary_report: bool,
    pub(crate) intel_check: bool,
    pub(crate) patch_scan: bool,
    pub(crate) patch_install: bool,
    pub(crate) sandbox_mode: bool,
    pub(crate) esf_status_mode: bool,
    pub(crate) esf_native_mode: bool,
    pub(crate) remediate_mode: bool,
    pub(crate) rescue_inspect_mode: bool,
    pub(crate) rescue_inspect_path: Option<String>,
    pub(crate) rescue_decrypt_mode: bool,
    pub(crate) rescue_copy_root: Option<String>,
    pub(crate) rescue_input_copy: Option<String>,
    pub(crate) rescue_master_file: Option<String>,
    pub(crate) rescue_output: Option<String>,
    pub(crate) rescue_marker: Option<String>,
    pub(crate) rescue_expected_sha: Option<String>,
    pub(crate) rescue_scan_mode: bool,
    pub(crate) rescue_scan_path: Option<String>,
    pub(crate) rescue_out_base: Option<String>,
    pub(crate) rescue_indicators_mode: bool,
    pub(crate) rescue_indicators_path: Option<String>,
    pub(crate) rescue_max_per_marker: usize,
    pub(crate) seal_evidence_mode: bool,
    pub(crate) seal_evidence_source: Option<String>,
    pub(crate) seal_evidence_dest: Option<String>,
    pub(crate) verify_seal_mode: bool,
    pub(crate) verify_seal_dir: Option<String>,
    pub(crate) read_only_cli: bool,
}

impl Flags {
    pub(crate) fn parse(args: &[String]) -> Self {
        let demo = args.iter().any(|a| a == "--demo");
        let cli_check = args.iter().any(|a| a == "--check");
        let watchdog = args.iter().any(|a| a == "--watchdog");
        let daemon = args.iter().any(|a| a == "--daemon");
        let collect_mode = args.iter().any(|a| a == "--collect");
        let collect_dir = flag_value(args, "--collect").filter(|v| !v.starts_with("--"));
        let hunt_mode = args.iter().any(|a| a == "--hunt");
        let hunt_query = flag_value(args, "--hunt").filter(|v| !v.starts_with("--"));
        let esf_feed = flag_value(args, "--esf-feed")
            .filter(|v| !v.starts_with("--"))
            .or_else(|| {
                std::env::var("RANSOM_GUARD_ESF_FEED")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            });
        let esf_response = flag_value(args, "--esf-response").filter(|v| !v.starts_with("--"));
        let sync_intel = args.iter().any(|a| a == "--sync-intel");
        let scan_memory = args.iter().any(|a| a == "--scan-memory");
        let scan_pid = flag_value(args, "--pid").and_then(|v| v.trim().parse::<u32>().ok());
        let keystream_mode = args.iter().any(|a| a == "--keystream");
        let ks_plain = flag_value(args, "--plain").filter(|v| !v.starts_with("--"));
        let ks_cipher = flag_value(args, "--cipher").filter(|v| !v.starts_with("--"));
        let ks_dir = flag_value(args, "--scan-dir").filter(|v| !v.starts_with("--"));
        let ks_skip = flag_value(args, "--skip").and_then(|v| v.trim().parse::<usize>().ok());
        let family_mode = args.iter().any(|a| a == "--family");
        let family_dir = flag_value(args, "--dir").filter(|v| !v.starts_with("--"));
        let family_package = args.iter().any(|a| a == "--package");
        let backup_mode = args.iter().any(|a| a == "--backup-check");
        let dll_mode = args.iter().any(|a| a == "--dll-hijack");
        let file_scan_mode = args.iter().any(|a| a == "--scan");
        let file_scan_target = flag_value(args, "--scan").filter(|v| !v.starts_with("--"));
        let sysaudit_mode = args.iter().any(|a| a == "--security-audit");
        let activity_mode = args.iter().any(|a| a == "--activity");
        let canary_report = args.iter().any(|a| a == "--canary-report");
        let intel_check = args.iter().any(|a| a == "--intel-check");
        let patch_scan = args.iter().any(|a| a == "--patch-scan");
        let patch_install = args.iter().any(|a| a == "--patch-install");
        let sandbox_mode = args.iter().any(|a| a == "--sandbox");
        let esf_status_mode = args.iter().any(|a| a == "--esf-status");
        let esf_native_mode = args.iter().any(|a| a == "--esf-native");
        let remediate_mode = args.iter().any(|a| a == "--remediate");
        // C3RB3R / .L0CK3D 应急恢复与证据封存命令行入口（只读或写入显式新路径后退出）
        let rescue_inspect_mode = args.iter().any(|a| a == "--rescue-inspect");
        let rescue_inspect_path = flag_value(args, "--rescue-inspect").filter(|v| !v.starts_with("--"));
        let rescue_decrypt_mode = args.iter().any(|a| a == "--rescue-decrypt");
        let rescue_copy_root = flag_value(args, "--copy-root").filter(|v| !v.starts_with("--"));
        let rescue_input_copy = flag_value(args, "--input-copy").filter(|v| !v.starts_with("--"));
        let rescue_master_file = flag_value(args, "--master-file").filter(|v| !v.starts_with("--"));
        let rescue_output = flag_value(args, "--output").filter(|v| !v.starts_with("--"));
        let rescue_marker = flag_value(args, "--marker").filter(|v| !v.starts_with("--"));
        let rescue_expected_sha = flag_value(args, "--expected-sha256").filter(|v| !v.starts_with("--"));
        let rescue_scan_mode = args.iter().any(|a| a == "--rescue-scan");
        let rescue_scan_path = flag_value(args, "--rescue-scan").filter(|v| !v.starts_with("--"));
        let rescue_out_base = flag_value(args, "--out").filter(|v| !v.starts_with("--"));
        let rescue_indicators_mode = args.iter().any(|a| a == "--rescue-indicators");
        let rescue_indicators_path = flag_value(args, "--rescue-indicators").filter(|v| !v.starts_with("--"));
        let rescue_max_per_marker = flag_value(args, "--max")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(rescue::indicators::DEFAULT_MAX_PER_MARKER);
        let seal_evidence_mode = args.iter().any(|a| a == "--seal-evidence");
        let seal_evidence_source = flag_value(args, "--seal-evidence").filter(|v| !v.starts_with("--"));
        let seal_evidence_dest = flag_value(args, "--dest").filter(|v| !v.starts_with("--"));
        let verify_seal_mode = args.iter().any(|a| a == "--verify-seal");
        let verify_seal_dir = flag_value(args, "--verify-seal").filter(|v| !v.starts_with("--"));
        let read_only_cli = cli_check
            || collect_mode
            || hunt_mode
            || sync_intel
            || scan_memory
            || keystream_mode
            || family_mode
            || backup_mode
            || dll_mode
            || sysaudit_mode
            || activity_mode
            || canary_report
            || intel_check
            || patch_scan
            || patch_install
            || sandbox_mode
            || esf_status_mode
            || esf_native_mode
            || rescue_inspect_mode
            || rescue_decrypt_mode
            || rescue_scan_mode
            || rescue_indicators_mode
            || seal_evidence_mode
            || verify_seal_mode;
        Flags {
            demo,
            cli_check,
            watchdog,
            daemon,
            collect_mode,
            collect_dir,
            hunt_mode,
            hunt_query,
            esf_feed,
            esf_response,
            sync_intel,
            scan_memory,
            scan_pid,
            keystream_mode,
            ks_plain,
            ks_cipher,
            ks_dir,
            ks_skip,
            family_mode,
            family_dir,
            family_package,
            backup_mode,
            dll_mode,
            file_scan_mode,
            file_scan_target,
            sysaudit_mode,
            activity_mode,
            canary_report,
            intel_check,
            patch_scan,
            patch_install,
            sandbox_mode,
            esf_status_mode,
            esf_native_mode,
            remediate_mode,
            rescue_inspect_mode,
            rescue_inspect_path,
            rescue_decrypt_mode,
            rescue_copy_root,
            rescue_input_copy,
            rescue_master_file,
            rescue_output,
            rescue_marker,
            rescue_expected_sha,
            rescue_scan_mode,
            rescue_scan_path,
            rescue_out_base,
            rescue_indicators_mode,
            rescue_indicators_path,
            rescue_max_per_marker,
            seal_evidence_mode,
            seal_evidence_source,
            seal_evidence_dest,
            verify_seal_mode,
            verify_seal_dir,
            read_only_cli,
        }
    }
}

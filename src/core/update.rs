//! 在线升级检查 / Online update & signed rollout policy
//!
//! 升级规则由签名清单（`RGUP1.<载荷>.<签名>`）承载，用内置 Ed25519 公钥验签，支持：
//! - 通道（stable / beta）、最低版本、强制升级、灰度百分比
//! - 指定密钥用户：机器码白名单、授权码编号白名单、必须已激活授权
//! 清单不可用或未配置时，回退到 GitHub Releases 公共 API 做基础版本检查

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::http;
use crate::core::license;

/// 最新版本查询接口（匿名访问，GitHub 限流 60 次/小时/IP，足够日常检查）
const API_LATEST: &str = "https://api.github.com/repos/kamalyes/ransom-guard/releases/latest";
/// 下载页（无 Release 或检查失败时兜底）
pub const RELEASES_PAGE: &str = "https://github.com/kamalyes/ransom-guard/releases";
/// 签名清单前缀
pub const POLICY_PREFIX: &str = "RGUP1";

/// 发布包资产
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

/// 新版本信息
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub published_at: String,
    pub notes: String,
    pub page_url: String,
    pub asset: Option<ReleaseAsset>,
    /// 是否强制升级（当前版本低于清单 min_version，或清单标记 required）
    pub required: bool,
}

/// 签名升级清单中的单平台资产
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyAsset {
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
}

/// 签名升级清单
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub min_version: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub rollout_percent: u8,
    #[serde(default)]
    pub allow_machines: Vec<String>,
    #[serde(default)]
    pub allow_serials: Vec<String>,
    #[serde(default)]
    pub require_license: bool,
    #[serde(default)]
    pub expires: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub page_url: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub assets: Vec<PolicyAsset>,
    /// 是否为签名清单（解析时填充，不参与序列化）
    #[serde(skip)]
    pub signed: bool,
}

/// 升级检查上下文
#[derive(Clone, Debug, Default)]
pub struct CheckContext {
    pub current_version: String,
    pub machine: String,
    pub license_serial: Option<String>,
    pub licensed: bool,
    /// 用户选择的通道：stable / beta
    pub channel: String,
    /// 签名清单地址（为空则回退 GitHub API）
    pub manifest_url: String,
}

/// 检查结果
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckResult {
    /// 已是最新
    UpToDate { latest: String },
    /// 有新版本
    Available(UpdateInfo),
    /// 清单规则不允许本次升级（指定密钥用户 / 灰度 / 通道 / 授权要求）
    Blocked { reason: String },
}

#[derive(Deserialize)]
struct ApiRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<ApiAsset>,
}

#[derive(Deserialize)]
struct ApiAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// 当前平台对应的发布包关键字（与 scripts/package-release.sh 的命名保持一致）
pub fn platform_key() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Windows-x64"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macOS-arm64"
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        "macOS-x64"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "Linux-x64"
    }
}

/// 去掉版本号前缀 v / V
pub fn normalize_version(v: &str) -> String {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .trim()
        .to_string()
}

fn parse_version(v: &str) -> (u64, u64, u64) {
    let clean = normalize_version(v);
    let mut it = clean.split('.').map(|p| {
        p.chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u64>()
            .unwrap_or(0)
    });
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

/// 语义化版本比较：latest 是否比 current 更新
pub fn is_newer(latest: &str, current: &str) -> bool {
    parse_version(latest) > parse_version(current)
}

/// 机器码归一化（去分隔符、转大写），用于白名单比对
pub fn normalize_machine(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// 灰度分桶：机器码哈希后落到 0–99，保证同一机器结果稳定
pub fn rollout_bucket(machine: &str) -> u8 {
    let digest = Sha256::digest(machine.as_bytes());
    let n = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    (n % 100) as u8
}

/// 按平台关键字挑选资产（大小写不敏感）
pub fn pick_asset(assets: &[ReleaseAsset], key: &str) -> Option<ReleaseAsset> {
    let key = key.to_ascii_lowercase();
    assets
        .iter()
        .find(|a| {
            let name = a.name.to_ascii_lowercase();
            name.contains(&key) && name.ends_with(".zip")
        })
        .cloned()
}

/// 解析升级清单：`RGUP1.<载荷>.<签名>` 需通过内置公钥验签；纯 JSON 仅 debug 构建接受
pub fn parse_policy(text: &str) -> Result<Policy, String> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix(POLICY_PREFIX) {
        let rest = rest.strip_prefix('.').ok_or("清单格式非法（缺少分隔符）")?;
        let mut parts = rest.split('.');
        let payload_b64 = parts.next().unwrap_or("");
        let sig_b64 = parts.next().unwrap_or("");
        if payload_b64.is_empty() || sig_b64.is_empty() || parts.next().is_some() {
            return Err("清单格式非法（应为 RGUP1.<载荷>.<签名>）".into());
        }
        let bytes = license::verify_signed_text(payload_b64, sig_b64)?;
        let payload = String::from_utf8(bytes).map_err(|_| "清单载荷不是有效文本")?;
        let mut policy: Policy =
            serde_json::from_str(&payload).map_err(|e| format!("清单解析失败: {e}"))?;
        policy.signed = true;
        Ok(policy)
    } else if cfg!(debug_assertions) {
        // 调试构建允许未签名清单，便于本地联调；发布版必须签名，防止被中间人替换
        let policy: Policy =
            serde_json::from_str(text).map_err(|e| format!("清单解析失败: {e}"))?;
        Ok(policy)
    } else {
        Err("升级清单未签名，已拒绝使用（发布版只接受 RGUP1 签名清单）".into())
    }
}

/// 用私钥签发升级清单，返回 `RGUP1.<载荷>.<签名>`
pub fn sign_policy(private_key_b64: &str, json_text: &str) -> Result<String, String> {
    // 先按结构校验一遍，避免把错误 JSON 签成正式清单
    let _: Policy = serde_json::from_str(json_text).map_err(|e| format!("清单 JSON 非法: {e}"))?;
    let (payload, sig) = license::sign_text(private_key_b64, json_text.trim())?;
    Ok(format!("{POLICY_PREFIX}.{payload}.{sig}"))
}

fn policy_asset(policy: &Policy) -> Option<ReleaseAsset> {
    let key = platform_key().to_ascii_lowercase();
    policy
        .assets
        .iter()
        .find(|a| a.platform.to_ascii_lowercase().contains(&key) && !a.url.is_empty())
        .map(|a| ReleaseAsset {
            name: a
                .url
                .rsplit('/')
                .next()
                .unwrap_or("RansomGuard.zip")
                .to_string(),
            url: a.url.clone(),
            size: a.size,
        })
}

/// 按清单规则评估本次升级是否对该用户开放
pub fn evaluate(policy: &Policy, ctx: &CheckContext) -> CheckResult {
    let latest = normalize_version(&policy.version);
    if latest.is_empty() {
        return CheckResult::Blocked {
            reason: "清单缺少版本号".into(),
        };
    }
    // 清单有效期
    if !policy.expires.trim().is_empty() {
        if let Ok(date) = chrono::NaiveDate::parse_from_str(policy.expires.trim(), "%Y-%m-%d") {
            if date < chrono::Local::now().date_naive() {
                return CheckResult::Blocked {
                    reason: format!("升级清单已于 {} 过期", policy.expires.trim()),
                };
            }
        }
    }
    // 通道：stable 用户不收 beta 清单
    let policy_channel = policy.channel.trim().to_ascii_lowercase();
    let user_channel = {
        let c = ctx.channel.trim().to_ascii_lowercase();
        if c.is_empty() {
            "stable".to_string()
        } else {
            c
        }
    };
    if policy_channel == "beta" && user_channel != "beta" {
        return CheckResult::Blocked {
            reason: "该版本属于 beta 通道，当前为 stable 通道".into(),
        };
    }
    if user_channel == "beta" && policy_channel == "stable" {
        // beta 用户也能收 stable，无需阻止
    }
    // 指定密钥用户：机器码白名单
    if !policy.allow_machines.is_empty() {
        let me = normalize_machine(&ctx.machine);
        let hit = policy
            .allow_machines
            .iter()
            .any(|m| normalize_machine(m) == me && !me.is_empty());
        if !hit {
            return CheckResult::Blocked {
                reason: "该版本定向发放，当前机器码不在白名单".into(),
            };
        }
    }
    // 指定密钥用户：授权码编号白名单
    if !policy.allow_serials.is_empty() {
        let serial = ctx.license_serial.clone().unwrap_or_default();
        let hit = !serial.is_empty()
            && policy
                .allow_serials
                .iter()
                .any(|s| s.trim().eq_ignore_ascii_case(serial.trim()));
        if !hit {
            return CheckResult::Blocked {
                reason: "该版本定向发放，当前授权码编号不在白名单".into(),
            };
        }
    }
    // 必须已激活授权
    if policy.require_license && !ctx.licensed {
        return CheckResult::Blocked {
            reason: "该版本仅向已激活授权的用户开放".into(),
        };
    }
    // 灰度：按机器码稳定分桶
    if policy.rollout_percent > 0 && policy.rollout_percent < 100 {
        let bucket = rollout_bucket(&ctx.machine);
        if bucket >= policy.rollout_percent {
            return CheckResult::Blocked {
                reason: format!(
                    "灰度发布未覆盖当前机器（分桶 {}，当前批次 {}%）",
                    bucket, policy.rollout_percent
                ),
            };
        }
    }
    // 版本判定
    if !is_newer(&latest, &ctx.current_version) {
        return CheckResult::UpToDate { latest };
    }
    let required = policy.required
        || (!policy.min_version.trim().is_empty()
            && is_newer(&policy.min_version, &ctx.current_version));
    CheckResult::Available(UpdateInfo {
        current: normalize_version(&ctx.current_version),
        latest,
        published_at: if policy.published_at.trim().is_empty() {
            String::new()
        } else {
            policy.published_at.clone()
        },
        notes: policy.notes.clone(),
        page_url: if policy.page_url.trim().is_empty() {
            RELEASES_PAGE.to_string()
        } else {
            policy.page_url.clone()
        },
        asset: policy_asset(policy),
        required,
    })
}

fn api_check(ctx: &CheckContext) -> Result<CheckResult, String> {
    let resp = http::get(
        API_LATEST,
        &[
            ("Accept", "application/vnd.github+json"),
            ("X-GitHub-Api-Version", "2022-11-28"),
        ],
        512 * 1024,
    )?;
    if resp.status == 404 {
        return Ok(CheckResult::UpToDate {
            latest: normalize_version(&ctx.current_version),
        });
    }
    if resp.status != 200 {
        return Err(format!("GitHub 返回 HTTP {}", resp.status));
    }
    let api: ApiRelease = resp.json()?;
    let latest = normalize_version(&api.tag_name);
    if latest.is_empty() || !is_newer(&latest, &ctx.current_version) {
        return Ok(CheckResult::UpToDate { latest });
    }
    let assets: Vec<ReleaseAsset> = api
        .assets
        .into_iter()
        .map(|a| ReleaseAsset {
            name: a.name,
            url: a.browser_download_url,
            size: a.size,
        })
        .collect();
    Ok(CheckResult::Available(UpdateInfo {
        current: normalize_version(&ctx.current_version),
        latest,
        published_at: api.published_at.unwrap_or_default(),
        notes: api.body.unwrap_or_default(),
        page_url: api
            .html_url
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| RELEASES_PAGE.to_string()),
        asset: pick_asset(&assets, platform_key()),
        required: false,
    }))
}

/// 检查更新：配置了签名清单则按规则评估，否则回退 GitHub Releases API
pub fn check_with_context(ctx: &CheckContext) -> Result<CheckResult, String> {
    if ctx.manifest_url.trim().is_empty() {
        return api_check(ctx);
    }
    let resp = http::get(ctx.manifest_url.trim(), &[], 512 * 1024)?;
    if resp.status != 200 {
        return Err(format!("升级清单返回 HTTP {}", resp.status));
    }
    let policy = parse_policy(&resp.text())?;
    Ok(evaluate(&policy, ctx))
}

/// 用系统默认浏览器打开下载页
pub fn open_releases_page(url: &str) -> Result<(), String> {
    let url = if url.is_empty() { RELEASES_PAGE } else { url };
    #[cfg(target_os = "macos")]
    let out = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let out = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let out = std::process::Command::new("xdg-open").arg(url).spawn();
    out.map(|_| ()).map_err(|e| format!("打开浏览器失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(s: &str) -> chrono::NaiveDate {
        chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn base_ctx() -> CheckContext {
        CheckContext {
            current_version: "0.2.0".into(),
            machine: "C6A4-EAB9-41FD-8C3B".into(),
            license_serial: None,
            licensed: false,
            channel: "stable".into(),
            manifest_url: String::new(),
        }
    }

    fn base_policy() -> Policy {
        Policy {
            version: "0.3.0".into(),
            channel: "stable".into(),
            rollout_percent: 0,
            page_url: String::new(),
            published_at: "2026-12-20T00:00:00Z".into(),
            expires: date_to_str(2030, 1, 1),
            ..Default::default()
        }
    }

    fn date_to_str(y: i32, m: u32, d: u32) -> String {
        chrono::NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .format("%Y-%m-%d")
            .to_string()
    }

    #[test]
    fn version_compare_handles_prefix_and_missing_parts() {
        assert!(is_newer("v0.3.0", "0.2.0"));
        assert!(is_newer("0.2.1", "0.2.0"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("v0.1.9", "0.2.0"));
        assert!(is_newer("1.0", "0.9.9"));
        assert_eq!(normalize_version(" v0.2.0 "), "0.2.0");
        assert!(!is_newer("", "0.2.0"));
    }

    #[test]
    fn asset_pick_matches_platform_and_zip() {
        let assets = vec![
            ReleaseAsset {
                name: "RansomGuard-0.3.0-macOS-arm64.zip".into(),
                url: "u1".into(),
                size: 1,
            },
            ReleaseAsset {
                name: "RansomGuard-0.3.0-Windows-x64.zip".into(),
                url: "u3".into(),
                size: 3,
            },
            ReleaseAsset {
                name: "checksums.txt".into(),
                url: "u4".into(),
                size: 4,
            },
        ];
        assert_eq!(
            pick_asset(&assets, "macOS-arm64").map(|a| a.name),
            Some("RansomGuard-0.3.0-macOS-arm64.zip".to_string())
        );
        assert_eq!(pick_asset(&assets, "Windows-x64").map(|a| a.size), Some(3));
        assert!(pick_asset(&assets, "Linux-x64").is_none());
    }

    #[test]
    fn policy_allows_normal_upgrade_and_marks_required() {
        let ctx = base_ctx();
        let mut policy = base_policy();
        match evaluate(&policy, &ctx) {
            CheckResult::Available(info) => {
                assert_eq!(info.latest, "0.3.0");
                assert!(!info.required);
                assert_eq!(info.page_url, RELEASES_PAGE);
            }
            other => panic!("应判定为可升级: {other:?}"),
        }
        policy.min_version = "0.2.5".into();
        match evaluate(&policy, &ctx) {
            CheckResult::Available(info) => assert!(info.required, "低于 min_version 应为强制升级"),
            other => panic!("应判定为可升级: {other:?}"),
        }
    }

    #[test]
    fn machine_and_serial_whitelists_gate_rollout() {
        let ctx = base_ctx();
        let mut policy = base_policy();
        policy.allow_machines = vec!["c6a4-eab9-41fd-8c3b".into()];
        assert!(matches!(
            evaluate(&policy, &ctx),
            CheckResult::Available(_)
        ));
        policy.allow_machines = vec!["FFFF-0000-1111-2222".into()];
        match evaluate(&policy, &ctx) {
            CheckResult::Blocked { reason } => assert!(reason.contains("机器码")),
            other => panic!("白名单外应被拦截: {other:?}"),
        }

        let mut policy = base_policy();
        policy.allow_serials = vec!["SN-2026-001".into()];
        match evaluate(&policy, &ctx) {
            CheckResult::Blocked { reason } => assert!(reason.contains("授权码编号")),
            other => panic!("未授权用户应被拦截: {other:?}"),
        }
        let mut licensed_ctx = base_ctx();
        licensed_ctx.licensed = true;
        licensed_ctx.license_serial = Some("sn-2026-001".into());
        assert!(matches!(
            evaluate(&policy, &licensed_ctx),
            CheckResult::Available(_)
        ));
    }

    #[test]
    fn channel_expiry_license_and_rollout_rules() {
        let ctx = base_ctx();
        let mut policy = base_policy();
        policy.channel = "beta".into();
        match evaluate(&policy, &ctx) {
            CheckResult::Blocked { reason } => assert!(reason.contains("beta")),
            other => panic!("stable 用户不应收到 beta: {other:?}"),
        }

        let mut policy = base_policy();
        policy.expires = date_to_str(2020, 1, 1);
        assert!(matches!(
            evaluate(&policy, &ctx),
            CheckResult::Blocked { .. }
        ));

        let mut policy = base_policy();
        policy.require_license = true;
        assert!(matches!(
            evaluate(&policy, &ctx),
            CheckResult::Blocked { .. }
        ));

        // 灰度：分桶稳定的机器码必然落入某个区间
        let bucket = rollout_bucket(&ctx.machine);
        let mut policy = base_policy();
        policy.rollout_percent = bucket + 1;
        assert!(matches!(
            evaluate(&policy, &ctx),
            CheckResult::Available(_)
        ));
        policy.rollout_percent = bucket;
        assert!(matches!(
            evaluate(&policy, &ctx),
            CheckResult::Blocked { .. }
        ));
    }

    #[test]
    fn unsigned_policy_rejected_in_release_only() {
        let json = r#"{"version":"0.3.0"}"#;
        let parsed = parse_policy(json);
        if cfg!(debug_assertions) {
            assert!(parsed.is_ok(), "debug 构建允许未签名清单");
        } else {
            assert!(parsed.is_err(), "发布构建必须拒绝未签名清单");
        }
        assert!(parse_policy("RGUP1.bad").is_err());
    }
}

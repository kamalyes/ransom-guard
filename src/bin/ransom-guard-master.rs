use ransom_guard::app::args::{arg_or_env, arg_u64_or_env, flag_value};
use ransom_guard::master::state::RetentionConfig;
use ransom_guard::master::{self, MasterOptions};
use ransom_guard::security::pki;
use ransom_guard::security::tls::TlsServerOptions;

fn opt_value(args: &[String], flag: &str, env_key: &str) -> Option<String> {
    flag_value(args, flag)
        .or_else(|| std::env::var(env_key).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s == "pki").unwrap_or(false) {
        if let Err(e) = pki::run_cli(&args) {
            eprintln!("pki 失败: {e}");
            std::process::exit(1);
        }
        return;
    }
    let listen = arg_or_env(&args, "--listen", "RANSOM_GUARD_MASTER_LISTEN", "127.0.0.1:19090");
    let db = flag_value(&args, "--db")
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let tls = TlsServerOptions {
        cert: opt_value(&args, "--tls-cert", "RANSOM_GUARD_MASTER_TLS_CERT"),
        key: opt_value(&args, "--tls-key", "RANSOM_GUARD_MASTER_TLS_KEY"),
        ca: opt_value(&args, "--tls-ca", "RANSOM_GUARD_MASTER_TLS_CA"),
        revoked_file: opt_value(&args, "--tls-revoked", "RANSOM_GUARD_MASTER_TLS_REVOKED"),
    };
    let defaults = RetentionConfig::default();
    let retention = RetentionConfig {
        alerts_days: arg_u64_or_env(
            &args,
            "--retention-alerts-days",
            "RANSOM_GUARD_RETENTION_ALERTS_DAYS",
            defaults.alerts_days as u64,
        ) as u32,
        audit_days: arg_u64_or_env(
            &args,
            "--retention-audit-days",
            "RANSOM_GUARD_RETENTION_AUDIT_DAYS",
            defaults.audit_days as u64,
        ) as u32,
        commands_days: arg_u64_or_env(
            &args,
            "--retention-commands-days",
            "RANSOM_GUARD_RETENTION_COMMANDS_DAYS",
            defaults.commands_days as u64,
        ) as u32,
        hunts_days: arg_u64_or_env(
            &args,
            "--retention-hunts-days",
            "RANSOM_GUARD_RETENTION_HUNTS_DAYS",
            defaults.hunts_days as u64,
        ) as u32,
        interval_secs: arg_u64_or_env(
            &args,
            "--retention-interval-secs",
            "RANSOM_GUARD_RETENTION_INTERVAL_SECS",
            defaults.interval_secs,
        ),
    };
    if let Err(e) = master::run(MasterOptions {
        listen,
        db,
        tls,
        retention,
    })
    .await
    {
        eprintln!("master 退出: {e}");
        std::process::exit(1);
    }
}

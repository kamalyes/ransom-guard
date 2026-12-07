use ransom_guard::agent::{self, AgentOptions};
use ransom_guard::app::args::{arg_or_env, arg_u64_or_env, flag_value, has_flag};
use ransom_guard::security::tls::TlsClientOptions;

fn opt_value(args: &[String], flag: &str, env_key: &str) -> Option<String> {
    flag_value(args, flag)
        .or_else(|| std::env::var(env_key).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let defaults = AgentOptions::default();
    let options = AgentOptions {
        master_addr: arg_or_env(
            &args,
            "--master",
            "RANSOM_GUARD_MASTER_ADDR",
            &defaults.master_addr,
        ),
        agent_id: opt_value(&args, "--agent-id", "RANSOM_GUARD_AGENT_ID").unwrap_or(defaults.agent_id),
        heartbeat_secs: arg_u64_or_env(&args, "--heartbeat-secs", "RANSOM_GUARD_HEARTBEAT_SECS", 5),
        demo_alert: has_flag(&args, "--demo-alert"),
        run_secs: flag_value(&args, "--run-secs").and_then(|v| v.parse().ok()),
        outbox_path: opt_value(&args, "--outbox", "RANSOM_GUARD_AGENT_OUTBOX"),
        policy_dir: opt_value(&args, "--policy-dir", "RANSOM_GUARD_AGENT_POLICY_DIR"),
        work_dir: opt_value(&args, "--work-dir", "RANSOM_GUARD_AGENT_WORK_DIR"),
        demo_data: has_flag(&args, "--demo-data"),
        tls: TlsClientOptions {
            ca: opt_value(&args, "--tls-ca", "RANSOM_GUARD_TLS_CA"),
            cert: opt_value(&args, "--tls-cert", "RANSOM_GUARD_TLS_CERT"),
            key: opt_value(&args, "--tls-key", "RANSOM_GUARD_TLS_KEY"),
            server_name: opt_value(&args, "--tls-server-name", "RANSOM_GUARD_TLS_SERVER_NAME"),
        },
        ..defaults
    };
    if let Err(e) = agent::run(options).await {
        eprintln!("agent 退出: {e}");
        std::process::exit(1);
    }
}

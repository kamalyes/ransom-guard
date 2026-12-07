use ransom_guard::app::args::{arg_or_env, flag_value};
use ransom_guard::controlapi::{self, ControlOptions};
use ransom_guard::security::tls::{TlsClientOptions, TlsServerOptions};

fn opt_value(args: &[String], flag: &str, env_key: &str) -> Option<String> {
    flag_value(args, flag)
        .or_else(|| std::env::var(env_key).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let listen = arg_or_env(&args, "--listen", "RANSOM_GUARD_CONTROL_LISTEN", "127.0.0.1:8284");
    let master_addr = arg_or_env(
        &args,
        "--master",
        "RANSOM_GUARD_MASTER_ADDR",
        "http://127.0.0.1:19090",
    );
    let token = opt_value(&args, "--token", "RANSOM_GUARD_CONTROL_TOKEN");
    let auth_config = opt_value(&args, "--auth-config", "RANSOM_GUARD_CONTROL_AUTH_CONFIG");
    let master_tls = TlsClientOptions {
        ca: opt_value(&args, "--master-tls-ca", "RANSOM_GUARD_MASTER_TLS_CA"),
        cert: opt_value(&args, "--master-tls-cert", "RANSOM_GUARD_MASTER_TLS_CERT"),
        key: opt_value(&args, "--master-tls-key", "RANSOM_GUARD_MASTER_TLS_KEY"),
        server_name: opt_value(
            &args,
            "--master-tls-server-name",
            "RANSOM_GUARD_MASTER_TLS_SERVER_NAME",
        ),
    };
    let listen_tls = TlsServerOptions {
        cert: opt_value(&args, "--listen-tls-cert", "RANSOM_GUARD_CONTROL_TLS_CERT"),
        key: opt_value(&args, "--listen-tls-key", "RANSOM_GUARD_CONTROL_TLS_KEY"),
        ca: opt_value(&args, "--listen-tls-ca", "RANSOM_GUARD_CONTROL_TLS_CA"),
        revoked_file: opt_value(
            &args,
            "--listen-tls-revoked",
            "RANSOM_GUARD_CONTROL_TLS_REVOKED",
        ),
    };
    if let Err(e) = controlapi::run(ControlOptions {
        listen,
        master_addr,
        token,
        auth_config,
        master_tls,
        listen_tls,
    })
    .await
    {
        eprintln!("control 退出: {e}");
        std::process::exit(1);
    }
}

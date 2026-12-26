//! PostgreSQL 持久化集成测试（需要真实实例）
//!
//! 运行方式：`TEST_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/db cargo test --offline --test pg_persistence`
//! 未设置环境变量时自动跳过，不影响离线默认测试

use std::collections::HashMap;

use ransom_guard::master::pg::PgClient;
use ransom_guard::master::state::{
    now_unix, verify_audit_records, verify_audit_records_anchored, RetentionConfig, SharedState,
};
use ransom_guard::domain::protocol::*;

fn policy_yaml(pattern: &str) -> String {
    format!(
        "version: 1\ncommand_rules:\n  - pattern: \"{pattern}\"\n    title: \"PG 测试规则\"\n    severity: high\n"
    )
}

fn register_req(id: &str) -> RegisterRequest {
    RegisterRequest {
        agent_id: id.to_string(),
        hostname: format!("host-{id}"),
        os: "macos".into(),
        arch: "aarch64".into(),
        version: "0.2.0".into(),
        labels: HashMap::from([("env".to_string(), "pg".to_string())]),
    }
}

#[test]
fn postgres_persistence_reload_and_audit_chain() {
    let Ok(dsn) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("跳过 PostgreSQL 持久化测试：未设置 TEST_DATABASE_URL");
        return;
    };
    let mut pg = PgClient::connect(&dsn).expect("连接测试 PostgreSQL 失败");
    pg.execute(
        "DROP TABLE IF EXISTS agents, policy_versions, alerts, hunts, hunt_results, commands, audit_log, audit_anchor, agent_audits CASCADE",
    )
    .expect("清理测试表失败");

    let state = SharedState::open(&dsn).expect("初始化 PostgreSQL 状态失败");
    assert!(state.has_store());

    state.register(register_req("pg-agent")).unwrap();
    state.register(register_req("pg-agent-2")).unwrap();

    let alert = AlertItem {
        alert_uuid: "pg-alert-1".into(),
        severity: Severity::Critical as i32,
        category: "文件".into(),
        title: "PG 告警".into(),
        detail: "持久化测试".into(),
        occurred_at_unix: 1000,
        dedup_key: "pg:k1".into(),
        auto_action: "隔离".into(),
        attack: vec!["T1486".into()],
    };
    assert_eq!(state.ingest_alerts("pg-agent", vec![alert.clone()]).unwrap(), 1);
    assert_eq!(state.ingest_alerts("pg-agent", vec![alert.clone()]).unwrap(), 0);

    let yaml1 = policy_yaml("pg-evil-v1");
    let yaml2 = policy_yaml("pg-evil-v2");
    let yaml3 = policy_yaml("pg-evil-v3");
    let p1 = state.publish_policy(&yaml1, "alice").unwrap();
    assert_eq!(p1.version, 1);
    let p2 = state.publish_policy(&yaml2, "alice").unwrap();
    assert_eq!(p2.version, 2);
    let rolled = state.rollback_policy(0, "bob").unwrap();
    assert_eq!(rolled.version, 1);
    state.record_policy_ack("pg-agent", 1, true, "").unwrap();
    state
        .record_policy_ack("pg-agent-2", 1, false, "模拟校验失败")
        .unwrap();

    let hunt = state
        .create_hunt(
            "Chrome-Helper",
            Some(HuntSelector {
                target_all: true,
                labels: HashMap::new(),
                agent_ids: Vec::new(),
            }),
            "hunter",
            0,
        )
        .unwrap();
    assert_eq!(hunt.total_targets, 2);
    let chunk = HuntResultChunk {
        hunt_id: hunt.hunt_id.clone(),
        agent_id: "pg-agent".into(),
        seq: 0,
        done: true,
        total: 1,
        truncated: false,
        items: vec![HuntResultItem {
            kind: "process".into(),
            title: "evil.exe".into(),
            detail: "pid=1".into(),
            fields: HashMap::from([("pid".to_string(), "1".to_string())]),
        }],
        error: String::new(),
        reported_at_unix: now_unix(),
    };
    state.record_hunt_result(chunk.clone()).unwrap();

    let mut params = HashMap::new();
    params.insert("pid".to_string(), "4".to_string());
    let cmd = state
        .create_command("pg-agent", CommandKind::KillProcess, params, "持久化测试", "alice", 300, false)
        .unwrap();
    let approved = state
        .approve_command(&cmd.command_id, "bob", true, "同意")
        .unwrap();
    assert!(state.mark_command_sent(&cmd.command_id, "pg-agent").unwrap());
    state
        .record_command_result(CommandResult {
            command_id: cmd.command_id.clone(),
            agent_id: "pg-agent".into(),
            success: false,
            result: String::new(),
            error: "受保护进程，拒绝结束".into(),
            nonce: approved.nonce.clone(),
            executed_at_unix: now_unix(),
        })
        .unwrap();

    let agent_audit = AgentAuditItem {
        audit_uuid: "pg-audit-1".into(),
        action: "agent.startup".into(),
        detail: "started".into(),
        occurred_at_unix: 2000,
    };
    assert_eq!(state.ingest_agent_audits("pg-agent", vec![agent_audit.clone()]).unwrap(), 1);

    let before = state.audit_records_ascending();
    verify_audit_records(&before).unwrap();
    let before_len = before.len();
    drop(state);
    drop(pg);

    // 重新打开：所有实体与审计链应完整恢复
    let state2 = SharedState::open(&dsn).expect("重新加载 PostgreSQL 状态失败");
    assert!(state2.has_store());
    let agents = state2.list_agents(AgentStatus::Unspecified);
    assert_eq!(agents.len(), 2);
    let agent = agents.iter().find(|a| a.agent_id == "pg-agent").unwrap();
    assert_eq!(agent.alert_count, 1);
    assert_eq!(agent.policy_version, 1);
    assert_eq!(agent.hostname, "host-pg-agent");
    assert_eq!(agent.labels.get("env").map(String::as_str), Some("pg"));

    let alerts = state2.list_alerts(Some("pg-agent"), Severity::Unspecified, AlertStatus::Unspecified, 10);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].title, "PG 告警");
    assert_eq!(alerts[0].auto_action, "隔离");
    assert_eq!(alerts[0].attack, vec!["T1486".to_string()]);
    // 重启后告警去重仍然生效
    assert_eq!(state2.ingest_alerts("pg-agent", vec![alert]).unwrap(), 0);

    let policies = state2.list_policies();
    assert_eq!(policies.len(), 2);
    assert_eq!(policies[0].content, yaml1);
    assert_eq!(policies[1].content, yaml2);
    assert!(policies[0].active);
    assert!(!policies[1].active);

    let drift = state2.get_policy_drift();
    assert_eq!(drift.active_version, 1);
    assert_eq!(drift.in_sync, 1);
    assert_eq!(drift.failed, 1);
    let a1 = drift.agents.iter().find(|a| a.agent_id == "pg-agent").unwrap();
    assert_eq!(a1.state, PolicySyncState::InSync as i32);
    let a2 = drift.agents.iter().find(|a| a.agent_id == "pg-agent-2").unwrap();
    assert_eq!(a2.state, PolicySyncState::Failed as i32);
    assert_eq!(a2.last_error, "模拟校验失败");

    let detail = state2.get_hunt(&hunt.hunt_id).unwrap();
    let task = detail.hunt.unwrap();
    assert_eq!(task.status, HuntStatus::Running as i32);
    assert_eq!(task.completed_targets, 1);
    assert_eq!(task.result_count, 1);
    assert_eq!(task.total_targets, 2);
    assert_eq!(detail.results.len(), 1);
    assert_eq!(detail.results[0].items[0].title, "evil.exe");
    // 重复分块幂等
    state2.record_hunt_result(chunk).unwrap();
    assert_eq!(state2.get_hunt(&hunt.hunt_id).unwrap().results.len(), 1);

    let got_cmd = state2.get_command(&cmd.command_id).unwrap();
    assert_eq!(got_cmd.status, CommandStatus::Failed as i32);
    assert_eq!(got_cmd.error, "受保护进程，拒绝结束");
    assert_eq!(got_cmd.approved_by, "bob");
    assert_eq!(got_cmd.nonce, approved.nonce);

    let after_reload = state2.audit_records_ascending();
    assert_eq!(after_reload.len(), before_len);
    verify_audit_records(&after_reload).unwrap();
    // Agent 审计去重状态也已恢复
    assert_eq!(state2.ingest_agent_audits("pg-agent", vec![agent_audit]).unwrap(), 0);

    // 新操作从恢复后的链尾继续递增
    let p3 = state2.publish_policy(&yaml3, "carol").unwrap();
    assert_eq!(p3.version, 3);
    let after_new = state2.audit_records_ascending();
    assert_eq!(after_new.len(), before_len + 1);
    verify_audit_records(&after_new).unwrap();
    assert_eq!(after_new.last().unwrap().prev_hash, after_reload.last().unwrap().hash);
    drop(state2);

    // 直接查库确认关键表行数
    let mut check = PgClient::connect(&dsn).unwrap();
    let rows = check.query("SELECT COUNT(*) FROM agents").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("2"));
    let rows = check.query("SELECT COUNT(*) FROM alerts").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("1"));
    let rows = check.query("SELECT COUNT(*) FROM policy_versions WHERE active = TRUE").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("1"));
    let rows = check.query("SELECT COUNT(*) FROM commands").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("1"));
    let rows = check.query("SELECT COUNT(*) FROM audit_log").unwrap();
    let audit_rows: usize = rows[0][0].as_deref().unwrap().parse().unwrap();
    assert_eq!(audit_rows, before_len + 1);

    // 存储写入失败：返回明确错误且不改内存态，不伪造成功
    let state3 = SharedState::open(&dsn).unwrap();
    let before_policies = state3.list_policies().len();
    let before_audits = state3.audit_records_ascending().len();
    check
        .query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'ransom-guard-master' AND pid <> pg_backend_pid()")
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let err = state3.publish_policy(&yaml3, "should-fail").unwrap_err();
    assert!(
        matches!(err, ransom_guard::master::state::StateError::Storage(_)),
        "期望 Storage 错误，实际: {err:?}"
    );
    assert_eq!(state3.list_policies().len(), before_policies);
    assert_eq!(state3.audit_records_ascending().len(), before_audits);

    let alerts_before = state3.list_alerts(Some("pg-agent"), Severity::Unspecified, AlertStatus::Unspecified, 10);
    assert_eq!(alerts_before[0].status, AlertStatus::Open as i32);
    let err = state3.ack_alert("pg-alert-1").unwrap_err();
    assert!(matches!(err, ransom_guard::master::state::StateError::Storage(_)));
    let alerts_after = state3.list_alerts(Some("pg-agent"), Severity::Unspecified, AlertStatus::Unspecified, 10);
    assert_eq!(alerts_after[0].status, AlertStatus::Open as i32);

    // 保留策略：清理过期数据并持久化审计锚点，重启后从锚点继续写链
    let state4 = SharedState::open(&dsn).unwrap();
    state4.set_retention_config(RetentionConfig {
        alerts_days: 1,
        audit_days: 1,
        commands_days: 1,
        hunts_days: 1,
        interval_secs: 0,
    });
    let pre_sweep = state4.audit_records_ascending();
    assert_eq!(pre_sweep.len(), before_len + 1);
    let last_before = pre_sweep.last().unwrap().clone();
    let report = state4.apply_retention_at(now_unix() + 10 * 86_400).unwrap();
    assert_eq!(report.alerts_deleted, 1);
    assert_eq!(report.commands_deleted, 1);
    assert_eq!(report.hunts_deleted, 0);
    assert_eq!(report.audit_deleted as usize, pre_sweep.len());
    assert_eq!(report.audit_anchor_seq, last_before.seq);
    assert_eq!(report.audit_anchor_hash, last_before.hash);
    assert_eq!(report.remaining_alerts, 0);
    assert_eq!(report.remaining_commands, 0);
    assert_eq!(report.remaining_hunts, 1);
    assert_eq!(report.remaining_audits, 0);
    assert!(state4.audit_records_ascending().is_empty());
    assert_eq!(state4.verify_audit_chain().unwrap(), 0);
    drop(state4);

    let state5 = SharedState::open(&dsn).unwrap();
    assert!(state5
        .list_alerts(Some("pg-agent"), Severity::Unspecified, AlertStatus::Unspecified, 10)
        .is_empty());
    assert!(state5
        .list_commands(Some("pg-agent"), CommandStatus::Unspecified, 10)
        .unwrap()
        .is_empty());
    assert!(state5.audit_records_ascending().is_empty());
    let (anchor_seq, anchor_hash) = state5.audit_anchor();
    assert_eq!(anchor_seq, last_before.seq);
    assert_eq!(anchor_hash, last_before.hash);

    let p4 = state5.publish_policy(&yaml3, "dave").unwrap();
    assert_eq!(p4.version, 4);
    let after_anchor = state5.audit_records_ascending();
    assert_eq!(after_anchor.len(), 1);
    assert_eq!(after_anchor[0].seq, last_before.seq + 1);
    assert_eq!(after_anchor[0].prev_hash, last_before.hash);
    assert_eq!(
        verify_audit_records_anchored(&after_anchor, anchor_seq, &anchor_hash).unwrap(),
        1
    );
    assert_eq!(state5.verify_audit_chain().unwrap(), 1);
    drop(state5);

    let mut check2 = PgClient::connect(&dsn).unwrap();
    let rows = check2.query("SELECT COUNT(*) FROM alerts").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("0"));
    let rows = check2.query("SELECT COUNT(*) FROM commands").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("0"));
    let rows = check2.query("SELECT COUNT(*) FROM hunts").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("1"));
    let rows = check2.query("SELECT COUNT(*) FROM audit_log").unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("1"));
    let rows = check2
        .query("SELECT pruned_seq, pruned_hash FROM audit_anchor WHERE id = 1")
        .unwrap();
    let expected_seq = last_before.seq.to_string();
    assert_eq!(rows[0][0].as_deref(), Some(expected_seq.as_str()));
    assert_eq!(rows[0][1].as_deref(), Some(last_before.hash.as_str()));
}

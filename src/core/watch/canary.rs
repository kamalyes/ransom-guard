//! 诱饵蜜罐文件 / Canary honeypot files
//!
//! 借鉴 Canarytokens / HoneyWire：
//! - 每个监控目录使用独立 token 生成随机化诱饵文件名与内容
//! - 每个诱饵带 SHA-256 内容指纹，事件发生时校验是否被篡改或删除
//! - 诱饵内容为低熵业务文本，被加密后会呈现高熵特征

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::constants::canary::{
    canaries_per_dir, canary_target_size, CANARY_CATEGORIES, CANARY_CATEGORY_GENERAL,
    CANARY_CONTENT, CANARY_PREFIX, CANARY_SUBDIR, CANARY_SUBDIRS, NESTED_CANARY_EXTS,
    ROOT_CANARY_EXTS, THEMED_CANARY_COUNT,
};
use crate::core::util::file::{sha256_bytes, sha256_file};
use crate::core::util::text::truncate;
use crate::model::{CanaryInfo, ProcInfo};

/// 蜜罐诱饵规格：路径、分类与内容生成方式统一描述
#[derive(Clone, Debug)]
pub struct CanarySpec {
    /// 相对监控目录的路径（统一使用 `/` 分隔）
    pub rel_path: String,
    /// 文件名
    pub name: String,
    /// 扩展名
    pub ext: String,
    /// 诱饵分类
    pub category: &'static str,
    /// 所在隐藏子目录（根部诱饵为空）
    pub nested_dir: String,
    /// 是否为中间件 / ERP 主题诱饵
    pub themed: bool,
}

/// 文件名或路径是否诱饵蜜罐
///
/// 兼容两类诱饵：根部带前缀的随机化诱饵，以及隐藏蜜罐盒内使用真实业务文件名的主题诱饵
pub fn is_canary_path(path: &Path) -> bool {
    let has_prefix = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase().starts_with(CANARY_PREFIX))
        .unwrap_or(false);
    if has_prefix {
        return true;
    }
    path.components().any(|c| match c {
        std::path::Component::Normal(name) => name
            .to_str()
            .map(|n| CANARY_SUBDIRS.iter().any(|s| n.eq_ignore_ascii_case(s)))
            .unwrap_or(false),
        _ => false,
    })
}

/// 为监控目录生成稳定 token（目录路径 SHA-256 前 8 位）
pub fn canary_token(dir: &Path) -> String {
    let norm = dir
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let digest = Sha256::digest(format!("ransomguard-canary|{norm}").as_bytes());
    let mut out = String::new();
    for b in digest.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 生成目录根部与隐藏子目录的随机化诱饵文件名
pub fn canary_names(dir: &Path) -> (Vec<String>, Vec<String>) {
    let token = canary_token(dir);
    let root = ROOT_CANARY_EXTS
        .iter()
        .enumerate()
        .map(|(i, ext)| format!("{CANARY_PREFIX}_{token}_{:02}.{ext}", i + 1))
        .collect();
    let nested = NESTED_CANARY_EXTS
        .iter()
        .enumerate()
        .map(|(i, ext)| format!("{CANARY_PREFIX}_{token}_{:02}.{ext}", i + 1))
        .collect();
    (root, nested)
}

fn spec_from_rel(rel: &str, category: &'static str, nested_dir: Option<&str>, themed: bool) -> CanarySpec {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_string();
    let ext = name
        .rsplit('.')
        .next()
        .unwrap_or("txt")
        .to_ascii_lowercase();
    CanarySpec {
        rel_path: rel.to_string(),
        name,
        ext,
        category,
        nested_dir: nested_dir.unwrap_or("").to_string(),
        themed,
    }
}

fn themed_spec(rel_under_box: &str, category: &'static str) -> CanarySpec {
    let rel = format!("{CANARY_SUBDIR}/{rel_under_box}");
    spec_from_rel(&rel, category, Some(CANARY_SUBDIR), true)
}

/// 生成 300 个中间件 / ERP 主题诱饵规格：数据库、Redis、Kafka、ClickHouse、常用中间件、金蝶、用友
fn themed_canary_specs() -> Vec<CanarySpec> {
    let mut out: Vec<CanarySpec> = Vec::with_capacity(THEMED_CANARY_COUNT);

    // Redis：8 节点 × dump.rdb / appendonly.aof / redis.conf / nodes.conf / users.acl
    for n in 1..=8 {
        for file in [
            "dump.rdb",
            "appendonly.aof",
            "redis.conf",
            "nodes.conf",
            "users.acl",
        ] {
            out.push(themed_spec(&format!("middleware/redis/node-{n:02}/{file}"), "Redis"));
        }
    }

    // Kafka：5 broker 配置 + 10 分区日志 + 5 meta + 5 份 ZK/备份文件
    for b in 1..=5 {
        for file in [
            format!("kafka/broker-{b:02}/server.properties"),
            format!("kafka/broker-{b:02}/kafka_server_jaas.conf"),
            format!("kafka/broker-{b:02}/producer.properties"),
            format!("kafka/broker-{b:02}/consumer.properties"),
        ] {
            out.push(themed_spec(&file, "Kafka"));
        }
    }
    for p in 1..=10 {
        out.push(themed_spec(
            &format!("kafka/kafka-logs/payment-events-{p:02}/000000000000000000{p:02}.log"),
            "Kafka",
        ));
    }
    for b in 1..=5 {
        out.push(themed_spec(
            &format!("kafka/kafka-logs/broker-{b:02}/meta.properties"),
            "Kafka",
        ));
    }
    for file in [
        "kafka/zookeeper/zoo.cfg",
        "kafka/zookeeper/myid",
        "kafka/kafka-logs/partition-offsets.json",
        "kafka/kafka-logs/replica-assignment.json",
        "kafka/kafka_backup_2026.zip",
    ] {
        out.push(themed_spec(file, "Kafka"));
    }

    // ClickHouse：4 节点配置 + 12 份 system 表导出 + 8 份全量备份
    for n in 1..=4 {
        for file in [
            "config.xml",
            "users.xml",
            "metrika.xml",
            "config.d/keeper.xml",
            "config.d/remote_servers.xml",
        ] {
            out.push(themed_spec(&format!("clickhouse/node-{n:02}/{file}"), "ClickHouse"));
        }
    }
    for i in 1..=6 {
        out.push(themed_spec(
            &format!("clickhouse/exports/system.query_log-{i:02}.tsv"),
            "ClickHouse",
        ));
        out.push(themed_spec(
            &format!("clickhouse/exports/system.parts-{i:02}.tsv"),
            "ClickHouse",
        ));
    }
    for i in 1..=8 {
        out.push(themed_spec(
            &format!("clickhouse/backups/analytics_full_{i:02}.sql"),
            "ClickHouse",
        ));
    }

    // 数据库：MySQL / PostgreSQL / Oracle / SQL Server / MongoDB 各 5 节点
    for n in 1..=5 {
        for file in [
            format!("mysql/node-{n:02}/my.cnf"),
            format!("mysql/node-{n:02}/mysql_dump_{n:02}.sql"),
            format!("mysql/node-{n:02}/mysql-bin_{n:02}.log"),
            format!("postgresql/node-{n:02}/postgresql.conf"),
            format!("postgresql/node-{n:02}/pg_hba.conf"),
            format!("postgresql/node-{n:02}/pg_dump_{n:02}.sql"),
            format!("oracle/node-{n:02}/tnsnames.ora"),
            format!("oracle/node-{n:02}/expdp_{n:02}.dmp"),
            format!("mssql/node-{n:02}/master_{n:02}.bak"),
            format!("mssql/node-{n:02}/sqlserver_{n:02}.mdf"),
            format!("mongodb/node-{n:02}/mongod.conf"),
            format!("mongodb/node-{n:02}/mongodb_dump_{n:02}.archive"),
        ] {
            out.push(themed_spec(&file, "数据库"));
        }
    }

    // 常用中间件：Elasticsearch / ZooKeeper / RabbitMQ / Nacos / etcd / MinIO / RocketMQ / Nginx
    for file in [
        "middleware/elasticsearch/elasticsearch.yml",
        "middleware/elasticsearch/jvm.options",
        "middleware/elasticsearch/es_users.json",
        "middleware/elasticsearch/snapshot-repo.json",
        "middleware/elasticsearch/es_backup_2026.zip",
        "middleware/zookeeper/zoo.cfg",
        "middleware/zookeeper/myid",
        "middleware/zookeeper/snapshot-2026.snap",
        "middleware/rabbitmq/rabbitmq.conf",
        "middleware/rabbitmq/definitions.json",
        "middleware/rabbitmq/erlang.cookie",
        "middleware/rabbitmq/rabbitmq_backup_2026.zip",
        "middleware/nacos/application.properties",
        "middleware/nacos/cluster.conf",
        "middleware/nacos/nacos_config_export.zip",
        "middleware/nacos/nacos-mysql.sql",
        "middleware/etcd/etcd.conf.yml",
        "middleware/etcd/snapshot.db",
        "middleware/etcd/backup-2026.db",
        "middleware/minio/config.json",
        "middleware/minio/policy-backup.json",
        "middleware/minio/credentials.json",
        "middleware/rocketmq/namesrv.properties",
        "middleware/rocketmq/broker-a.properties",
        "middleware/rocketmq/broker-b.properties",
        "middleware/rocketmq/rocketmq_backup_2026.zip",
        "middleware/nginx/nginx.conf",
        "middleware/nginx/upstream.conf",
        "middleware/nginx/private.key",
        "middleware/nginx/backup-2026.tar.gz",
    ] {
        out.push(themed_spec(file, "中间件"));
    }

    // 金蝶 ERP：EAS / K3 / 云星空账套、凭证与许可文件
    for n in 1..=5 {
        for file in [
            format!("erp/kingdee/eas/eas_config_{n:02}.xml"),
            format!("erp/kingdee/eas/金蝶EAS_账套备份_{n:02}.bak"),
            format!("erp/kingdee/eas/eas_license_{n:02}.dat"),
            format!("erp/kingdee/eas/eas_server_{n:02}.log"),
            format!("erp/kingdee/k3/acct_{n:02}.mdb"),
            format!("erp/kingdee/k3/金蝶K3_凭证_{n:02}.dbf"),
            format!("erp/kingdee/k3/k3_backup_{n:02}.bak"),
            format!("erp/kingdee/cloud/kdcloud_tenant_{n:02}.bak"),
            format!("erp/kingdee/cloud/金蝶云星空_财务_{n:02}.xlsx"),
        ] {
            out.push(themed_spec(&file, "金蝶"));
        }
    }

    // 用友 ERP：U8 / NC / YonBIP 账套、凭证与许可文件
    for n in 1..=5 {
        for file in [
            format!("erp/yonyou/u8/用友U8_账套备份_{n:02}.bak"),
            format!("erp/yonyou/u8/u8_gl_voucher_{n:02}.dbf"),
            format!("erp/yonyou/u8/u8_license_{n:02}.dat"),
            format!("erp/yonyou/u8/u8_config_{n:02}.xml"),
            format!("erp/yonyou/nc/nc_metadata_{n:02}.zip"),
            format!("erp/yonyou/nc/nc_database_backup_{n:02}.sql"),
            format!("erp/yonyou/nc/nc_config_{n:02}.xml"),
            format!("erp/yonyou/yonbip/yonbip_finance_{n:02}.xlsx"),
            format!("erp/yonyou/yonbip/yonbip_backup_{n:02}.bak"),
        ] {
            out.push(themed_spec(&file, "用友"));
        }
    }

    debug_assert_eq!(out.len(), THEMED_CANARY_COUNT);
    out
}

/// 生成单个监控目录的全部诱饵规格（通用诱饵 + 中间件 / ERP 主题诱饵）
pub fn canary_specs(dir: &Path) -> Vec<CanarySpec> {
    let (root_names, nested_names) = canary_names(dir);
    let mut out: Vec<CanarySpec> = Vec::with_capacity(canaries_per_dir());
    for name in &root_names {
        out.push(spec_from_rel(name, CANARY_CATEGORY_GENERAL, None, false));
    }
    for sub in CANARY_SUBDIRS {
        for name in &nested_names {
            out.push(spec_from_rel(
                &format!("{sub}/{name}"),
                CANARY_CATEGORY_GENERAL,
                Some(sub),
                false,
            ));
        }
    }
    out.extend(themed_canary_specs());
    out
}

/// 每个监控目录的诱饵总数
pub fn canary_count_per_dir() -> usize {
    canaries_per_dir()
}

/// 按扩展名与目录 token 生成确定性的诱饵内容（含唯一 token 标记与伪随机业务填充）
pub fn canary_payload(name: &str, dir: &Path) -> Vec<u8> {
    let ext = name.rsplit('.').next().unwrap_or("txt").to_ascii_lowercase();
    let target = canary_target_size(&ext);
    let token = canary_token(dir);
    let mut data = Vec::with_capacity(target + 128);
    data.extend_from_slice(CANARY_CONTENT.as_bytes());
    data.extend_from_slice(format!("canary-token: {token}:{name}\n").as_bytes());
    let mut seed = format!("{token}|{name}").into_bytes();
    while data.len() < target {
        let digest = Sha256::digest(&seed);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let line = format!(
            "{};{};{};{}\n",
            &hex[0..8],
            &hex[8..16],
            &hex[16..24],
            &hex[24..32]
        );
        data.extend_from_slice(line.as_bytes());
        seed = digest.to_vec();
    }
    data.truncate(target.max(CANARY_CONTENT.len()));
    data
}

/// 主题诱饵的伪业务文件头（仅用于增加真实感，不包含任何真实凭据）
fn themed_decoy_header(category: &str) -> &'static str {
    match category {
        "Redis" => "# decoy redis configuration (fake data)\nport 6379\nbind 127.0.0.1\ndbfilename dump.rdb\n",
        "Kafka" => "# decoy kafka broker configuration (fake data)\nbroker.id=1\nlisteners=PLAINTEXT://127.0.0.1:9092\nlog.dirs=/var/lib/kafka-logs\n",
        "ClickHouse" => "<!-- decoy clickhouse configuration (fake data) -->\n<clickhouse><tcp_port>9000</tcp_port><http_port>8123</http_port></clickhouse>\n",
        "数据库" => "-- decoy database dump (fake data)\nCREATE TABLE canary_ledger(id INT, memo VARCHAR(64));\nINSERT INTO canary_ledger VALUES (1,'decoy');\n",
        "中间件" => "# decoy middleware configuration (fake data)\nendpoint=127.0.0.1:8080\ntls=false\n",
        "金蝶" => "# decoy Kingdee ERP backup (fake data)\ncompany=KINGDEE_DECOY\nperiod=2026-01\nrows=canary\n",
        "用友" => "# decoy Yonyou ERP backup (fake data)\ncompany=YONYOU_DECOY\nperiod=2026-01\nrows=canary\n",
        _ => "# decoy business data (fake data)\n",
    }
}

fn themed_canary_payload(spec: &CanarySpec, dir: &Path) -> Vec<u8> {
    let target = canary_target_size(&spec.ext).max(512);
    let token = canary_token(dir);
    let mut data = Vec::with_capacity(target + 128);
    data.extend_from_slice(CANARY_CONTENT.as_bytes());
    data.extend_from_slice(format!("canary-token: {token}:{}\n", spec.rel_path).as_bytes());
    data.extend_from_slice(themed_decoy_header(spec.category).as_bytes());
    let mut seed = format!("{token}|{}", spec.rel_path).into_bytes();
    while data.len() < target {
        let digest = Sha256::digest(&seed);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let line = format!(
            "{};{};{};{}\n",
            &hex[0..8],
            &hex[8..16],
            &hex[16..24],
            &hex[24..32]
        );
        data.extend_from_slice(line.as_bytes());
        seed = digest.to_vec();
    }
    data.truncate(target.max(CANARY_CONTENT.len()));
    data
}

fn canary_payload_for_spec(spec: &CanarySpec, dir: &Path) -> Vec<u8> {
    if spec.themed {
        themed_canary_payload(spec, dir)
    } else {
        canary_payload(&spec.name, dir)
    }
}

/// 从诱饵路径定位所属监控目录与相对路径；兼容根部诱饵与隐藏蜜罐盒内的任意深度主题诱饵
fn locate_canary_root(path: &Path) -> Option<(PathBuf, String)> {
    let mut cur = path.parent();
    while let Some(p) = cur {
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if CANARY_SUBDIRS.iter().any(|s| name.eq_ignore_ascii_case(s)) {
                let root = p.parent()?.to_path_buf();
                let rel = path
                    .strip_prefix(&root)
                    .ok()?
                    .to_string_lossy()
                    .replace('\\', "/");
                return Some((root, rel));
            }
        }
        cur = p.parent();
    }
    let parent = path.parent()?;
    let name = path.file_name()?.to_str()?;
    Some((parent.to_path_buf(), name.to_string()))
}

/// 根据路径推导该诱饵的期望 SHA-256 指纹；非当前命名规则返回 None
pub fn canary_expected_hash(path: &Path) -> Option<String> {
    let (dir, rel_path) = locate_canary_root(path)?;
    let spec = canary_specs(&dir)
        .into_iter()
        .find(|s| s.rel_path == rel_path)?;
    Some(sha256_bytes(&canary_payload_for_spec(&spec, &dir)))
}

/// 校验诱饵当前状态：返回 (是否被篡改, 当前熵值)
///
/// 文件不存在（被删除/改名）或哈希与期望不一致（内容被改写）均判定为被篡改
pub fn verify_canary(path: &Path) -> (bool, Option<f64>) {
    let expected = canary_expected_hash(path);
    let exists = path.exists();
    let actual = if exists {
        sha256_file(path).ok()
    } else {
        None
    };
    let entropy = if exists {
        crate::core::util::file::sample_file_entropy(path, 64 * 1024)
    } else {
        None
    };
    let tampered = match (expected, actual) {
        (Some(exp), Some(act)) => exp != act,
        // 旧版固定命名诱饵没有期望指纹，只要触发事件仍视为被篡改
        (None, _) => true,
        // 期望存在但文件已不存在（被删除/改名）
        (Some(_), None) => true,
    };
    (tampered, entropy)
}

/// 在监控目录根部与隐藏诱饵子目录创建诱饵文件（已存在则复用），返回可用诱饵总数
pub fn ensure_canaries(dirs: &[String]) -> usize {
    write_canaries(dirs, false)
}

/// 重新部署诱饵：强制覆盖已有诱饵内容，用于清除被篡改诱饵并恢复布防
pub fn redeploy_canaries(dirs: &[String]) -> usize {
    write_canaries(dirs, true)
}

fn write_canaries(dirs: &[String], overwrite: bool) -> usize {
    let mut count = 0usize;
    for d in dirs {
        let dir = Path::new(d);
        if !dir.is_dir() {
            continue;
        }
        for spec in canary_specs(dir) {
            let path: PathBuf = dir.join(&spec.rel_path);
            if overwrite || !path.exists() {
                if let Some(parent) = path.parent() {
                    if !parent.is_dir() && std::fs::create_dir_all(parent).is_err() {
                        continue;
                    }
                }
                if std::fs::write(&path, canary_payload_for_spec(&spec, dir)).is_err() {
                    continue;
                }
            }
            count += 1;
            // 分片写入并短暂让出，避免启动瞬间 1000+ 文件集中落盘造成磁盘抖动
            if count % 24 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }
    count
}

fn canary_info_from_spec(dir: &Path, spec: &CanarySpec) -> CanaryInfo {
    let path = dir.join(&spec.rel_path);
    let exists = path.exists();
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let state = if !exists {
        "已被删除"
    } else {
        let expected = sha256_bytes(&canary_payload_for_spec(spec, dir));
        match sha256_file(&path) {
            Ok(actual) if actual == expected => "已布防",
            _ => "已被篡改",
        }
    };
    CanaryInfo {
        path: path.display().to_string(),
        dir: dir.display().to_string(),
        name: spec.name.clone(),
        ext: spec.ext.clone(),
        size,
        nested: !spec.nested_dir.is_empty(),
        nested_dir: spec.nested_dir.clone(),
        category: spec.category.to_string(),
        state: state.to_string(),
        ..Default::default()
    }
}

/// 解析触发事件进程的名称与详情：优先原生 PID 查询，其次进程快照
pub fn resolve_process_for_pid(procs: &[ProcInfo], pid: u32) -> (String, String) {
    let snap = procs.iter().find(|p| p.process_id == pid);
    let cmd = snap
        .and_then(|p| p.command_line.clone())
        .or_else(|| snap.and_then(|p| p.executable_path.clone()))
        .unwrap_or_default();
    if let Some((name, path)) = crate::platform::process_identity(pid) {
        let detail = if !cmd.is_empty() { cmd } else { path };
        return (name, truncate(&detail, 220));
    }
    if let Some(p) = snap {
        return (p.name.clone(), truncate(&cmd, 220));
    }
    (format!("PID {pid}"), String::new())
}

/// 普通文件系统事件不带 PID 时的尽力归因：命令行直接引用诱饵文件，或唯一的已知危险进程
pub fn guess_process_for_watcher(
    procs: &[ProcInfo],
    dangerous: &std::collections::HashSet<u32>,
    path: &str,
) -> Option<(u32, String, String)> {
    let lower = path.to_ascii_lowercase();
    let fname = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    for p in procs {
        let Some(cmd) = &p.command_line else {
            continue;
        };
        let c = cmd.to_ascii_lowercase();
        if (!fname.is_empty() && c.contains(&fname)) || c.contains(&lower) {
            return Some((p.process_id, p.name.clone(), truncate(cmd, 220)));
        }
    }
    let mut matched = dangerous
        .iter()
        .filter_map(|pid| procs.iter().find(|p| p.process_id == *pid));
    let first = matched.next()?;
    if matched.next().is_some() {
        return None;
    }
    let detail = first
        .command_line
        .clone()
        .or_else(|| first.executable_path.clone())
        .unwrap_or_default();
    Some((first.process_id, first.name.clone(), truncate(&detail, 220)))
}

/// 列出所有已部署诱饵及当前状态（是否被篡改 / 删除），供界面查看
pub fn list_canaries(dirs: &[String]) -> Vec<CanaryInfo> {
    let mut out = Vec::new();
    for d in dirs {
        let dir = Path::new(d);
        if !dir.is_dir() {
            continue;
        }
        for spec in canary_specs(dir) {
            out.push(canary_info_from_spec(dir, &spec));
        }
    }
    out
}

/// 溯源报告中的攻击者画像（按进程名 + PID 聚合）
#[derive(Clone, Debug, Default, Serialize)]
pub struct CanaryAttacker {
    pub process: String,
    pub pid: Option<u32>,
    pub hit_canaries: usize,
    pub total_hits: u32,
    pub categories: Vec<String>,
    pub latest_time: String,
    pub latest_action: String,
    pub latest_target: String,
    pub phase: String,
    pub attack: String,
    pub detail: String,
}

/// 溯源报告中的单条诱饵命中记录
#[derive(Clone, Debug, Default, Serialize)]
pub struct CanaryHitRecord {
    pub path: String,
    pub name: String,
    pub category: String,
    pub dir: String,
    pub state: String,
    pub action: String,
    pub process: String,
    pub pid: Option<u32>,
    pub detail: String,
    pub time: String,
    pub hit_count: u32,
    pub phase: String,
    pub attack: String,
}

/// 分类统计
#[derive(Clone, Debug, Default, Serialize)]
pub struct CanaryCategoryStat {
    pub category: String,
    pub total: usize,
    pub hit: usize,
    pub abnormal: usize,
}

/// 蜜罐访问与攻击溯源报告
#[derive(Clone, Debug, Default, Serialize)]
pub struct CanaryTraceReport {
    pub generated_at: String,
    pub total_canaries: usize,
    pub armed_canaries: usize,
    pub abnormal_canaries: usize,
    pub hit_canaries: usize,
    pub total_hits: u32,
    pub attackers: Vec<CanaryAttacker>,
    pub categories: Vec<CanaryCategoryStat>,
    pub hits: Vec<CanaryHitRecord>,
}

fn phase_rank(phase: &str) -> u8 {
    match phase {
        "数据破坏 / 勒索" => 3,
        "凭据 / 数据收集" => 2,
        "诱饵访问 / 探测" => 1,
        _ => 0,
    }
}

/// 聚合蜜罐命中记录，生成攻击者画像、分类统计与攻击阶段映射报告
pub fn build_canary_trace(canaries: &[CanaryInfo], generated_at: &str) -> CanaryTraceReport {
    let mut report = CanaryTraceReport {
        generated_at: generated_at.to_string(),
        total_canaries: canaries.len(),
        ..Default::default()
    };
    for c in canaries {
        if c.state == "已布防" {
            report.armed_canaries += 1;
        }
        if c.is_alert() {
            report.abnormal_canaries += 1;
        }
    }
    let ordered: Vec<&str> = std::iter::once(CANARY_CATEGORY_GENERAL)
        .chain(CANARY_CATEGORIES.iter().copied())
        .collect();
    for cat in &ordered {
        let items: Vec<&CanaryInfo> = canaries.iter().filter(|c| c.category == *cat).collect();
        if items.is_empty() {
            continue;
        }
        report.categories.push(CanaryCategoryStat {
            category: (*cat).to_string(),
            total: items.len(),
            hit: items.iter().filter(|c| c.hit_count > 0).count(),
            abnormal: items.iter().filter(|c| c.is_alert()).count(),
        });
    }

    let mut hits: Vec<CanaryHitRecord> = Vec::new();
    let mut attackers_map: HashMap<(String, Option<u32>), CanaryAttacker> = HashMap::new();
    for c in canaries.iter().filter(|c| c.hit_count > 0) {
        report.hit_canaries += 1;
        report.total_hits = report.total_hits.saturating_add(c.hit_count);
        let action = if c.last_action.is_empty() {
            c.state.clone()
        } else {
            c.last_action.clone()
        };
        let (phase, attack) = c.attack_phase();
        let process = if c.last_process.is_empty() {
            "未知进程".to_string()
        } else {
            c.last_process.clone()
        };
        hits.push(CanaryHitRecord {
            path: c.path.clone(),
            name: c.name.clone(),
            category: c.category.clone(),
            dir: c.dir.clone(),
            state: c.state.clone(),
            action: action.clone(),
            process: process.clone(),
            pid: c.last_pid,
            detail: c.last_process_detail.clone(),
            time: c.last_time.clone(),
            hit_count: c.hit_count,
            phase: phase.to_string(),
            attack: attack.to_string(),
        });
        let key = (process.clone(), c.last_pid);
        let attacker = attackers_map
            .entry(key)
            .or_insert_with(|| CanaryAttacker {
                process,
                pid: c.last_pid,
                ..Default::default()
            });
        attacker.hit_canaries += 1;
        attacker.total_hits = attacker.total_hits.saturating_add(c.hit_count);
        if !c.category.is_empty() && !attacker.categories.contains(&c.category) {
            attacker.categories.push(c.category.clone());
        }
        let newer = c.last_time > attacker.latest_time;
        if newer || attacker.latest_action.is_empty() {
            if newer {
                attacker.latest_time = c.last_time.clone();
            }
            attacker.latest_action = action;
            attacker.latest_target = c.name.clone();
            attacker.detail = c.last_process_detail.clone();
        }
        if phase_rank(phase) > phase_rank(&attacker.phase)
            || (phase_rank(phase) == phase_rank(&attacker.phase) && newer)
        {
            attacker.phase = phase.to_string();
            attacker.attack = attack.to_string();
        }
    }
    hits.sort_by(|a, b| {
        b.time
            .cmp(&a.time)
            .then_with(|| b.hit_count.cmp(&a.hit_count))
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut attackers: Vec<CanaryAttacker> = attackers_map.into_values().collect();
    attackers.sort_by(|a, b| {
        b.total_hits
            .cmp(&a.total_hits)
            .then_with(|| b.latest_time.cmp(&a.latest_time))
            .then_with(|| a.process.cmp(&b.process))
    });
    report.attackers = attackers;
    report.hits = hits;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_report_groups_attackers_categories_and_phases() {
        let mut redis = CanaryInfo {
            path: "/tmp/d/.ransomguard_canary_box/middleware/redis/node-01/dump.rdb".into(),
            dir: "/tmp/d".into(),
            name: "dump.rdb".into(),
            category: "Redis".into(),
            ext: "rdb".into(),
            state: "访问触发".into(),
            hit_count: 3,
            last_process: "powershell.exe".into(),
            last_pid: Some(8888),
            last_action: "读取访问".into(),
            last_time: "2026-12-19 12:00:00".into(),
            last_process_detail: "powershell -enc abc".into(),
            ..Default::default()
        };
        redis.record_hit(
            Some(8888),
            "powershell.exe",
            "powershell -enc abc",
            "读取访问",
            "2026-12-19 12:00:00",
        );
        let kingdee = CanaryInfo {
            path: "/tmp/d/.ransomguard_canary_box/erp/kingdee/eas/金蝶EAS_账套备份_01.bak".into(),
            dir: "/tmp/d".into(),
            name: "金蝶EAS_账套备份_01.bak".into(),
            category: "金蝶".into(),
            ext: "bak".into(),
            state: "已被篡改".into(),
            hit_count: 1,
            last_process: "Chrome-Helper.exe".into(),
            last_pid: Some(31736),
            last_action: "写入修改".into(),
            last_time: "2026-12-19 12:05:00".into(),
            last_process_detail: "Chrome-Helper.exe --write".into(),
            ..Default::default()
        };
        let armed = CanaryInfo {
            path: "/tmp/d/.ransomguard_canary_ab12cd34_01.docx".into(),
            dir: "/tmp/d".into(),
            name: ".ransomguard_canary_ab12cd34_01.docx".into(),
            category: "通用".into(),
            state: "已布防".into(),
            ..Default::default()
        };
        let report = build_canary_trace(&[redis, kingdee, armed], "2026-12-19 12:10:00");
        assert_eq!(report.total_canaries, 3);
        assert_eq!(report.armed_canaries, 1);
        assert_eq!(report.abnormal_canaries, 2);
        assert_eq!(report.hit_canaries, 2);
        assert_eq!(report.total_hits, 5);
        assert_eq!(report.attackers.len(), 2);
        let top = &report.attackers[0];
        assert_eq!(top.process, "powershell.exe");
        assert_eq!(top.pid, Some(8888));
        assert_eq!(top.total_hits, 4);
        assert!(top.categories.contains(&"Redis".to_string()));
        assert_eq!(top.phase, "凭据 / 数据收集");
        assert_eq!(top.attack, "T1552");
        let hit = report
            .hits
            .iter()
            .find(|h| h.category == "金蝶")
            .unwrap();
        assert_eq!(hit.attack, "T1486");
        assert!(report
            .categories
            .iter()
            .any(|c| c.category == "Redis" && c.total == 1 && c.hit == 1));
    }

    #[test]
    fn canary_paths_are_recognized() {
        assert!(is_canary_path(Path::new(
            "/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx"
        )));
        assert!(is_canary_path(Path::new(
            "/tmp/.RansomGuard_Canary_2.xlsx"
        )));
        assert!(is_canary_path(Path::new(
            "/Users/a/Documents/.ransomguard_canary_box/middleware/redis/node-01/dump.rdb"
        )));
        assert!(!is_canary_path(Path::new("/Users/a/Documents/report.docx")));
    }

    #[test]
    fn themed_canary_catalog_has_expected_categories() {
        let specs = themed_canary_specs();
        assert_eq!(specs.len(), THEMED_CANARY_COUNT);
        let count = |cat: &str| specs.iter().filter(|s| s.category == cat).count();
        assert_eq!(count("数据库"), 60);
        assert_eq!(count("Redis"), 40);
        assert_eq!(count("Kafka"), 40);
        assert_eq!(count("ClickHouse"), 40);
        assert_eq!(count("中间件"), 30);
        assert_eq!(count("金蝶"), 45);
        assert_eq!(count("用友"), 45);
        // 相对路径唯一，避免部署互相覆盖
        let mut rels: Vec<&str> = specs.iter().map(|s| s.rel_path.as_str()).collect();
        rels.sort_unstable();
        rels.dedup();
        assert_eq!(rels.len(), specs.len());
        let dir = Path::new("/tmp/rg-demo-dir");
        assert_eq!(canary_specs(dir).len(), canaries_per_dir());
    }

    #[test]
    fn ensure_canaries_creates_randomized_files_and_reuses_them() {
        let dir = std::env::temp_dir().join(format!("rg-canary-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dirs = vec![dir.to_string_lossy().to_string()];
        let expected = canaries_per_dir();
        assert_eq!(ensure_canaries(&dirs), expected);

        let (root_names, nested_names) = canary_names(&dir);
        let first = dir.join(&root_names[0]);
        assert!(first.exists());
        assert!(is_canary_path(&first));
        let nested = dir.join(CANARY_SUBDIRS[0]).join(&nested_names[0]);
        assert!(nested.exists());
        let infos = list_canaries(&dirs);
        assert_eq!(infos.len(), expected);
        assert!(infos.iter().any(|c| c.nested && c.nested_dir == CANARY_SUBDIRS[1]));
        assert_eq!(infos.iter().filter(|c| c.category == CANARY_CATEGORY_GENERAL).count(), 36);
        assert!(infos.iter().all(|c| c.state == "已布防"));
        // 主题诱饵落盘在隐藏蜜罐盒内，并保持真实业务文件名与分类
        let redis = infos
            .iter()
            .find(|c| c.category == "Redis" && c.name == "dump.rdb")
            .unwrap();
        let redis_path = PathBuf::from(&redis.path);
        assert!(redis_path.exists());
        assert!(is_canary_path(&redis_path));
        let kingdee = infos.iter().find(|c| c.category == "金蝶").unwrap();
        assert!(Path::new(&kingdee.path).exists());
        assert_eq!(
            sha256_file(&redis_path).unwrap(),
            canary_expected_hash(&redis_path).unwrap()
        );
        assert!(!verify_canary(&redis_path).0);
        // 文件名包含目录 token
        assert!(root_names[0].contains(&canary_token(&dir)));
        // 内容含唯一 token 标记，哈希与期望一致
        let content = std::fs::read(&first).unwrap();
        let text = String::from_utf8_lossy(&content);
        assert!(text.contains(&format!("canary-token: {}", canary_token(&dir))));
        assert_eq!(
            sha256_file(&first).unwrap(),
            canary_expected_hash(&first).unwrap()
        );
        let (tampered, entropy) = verify_canary(&first);
        assert!(!tampered);
        assert!(entropy.unwrap() < 6.0);
        // 第二次调用复用已存在文件
        assert_eq!(ensure_canaries(&dirs), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_canary_detects_modification_and_deletion() {
        let dir = std::env::temp_dir().join(format!("rg-canary-tamper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dirs = vec![dir.to_string_lossy().to_string()];
        ensure_canaries(&dirs);
        let (root_names, _) = canary_names(&dir);
        let path = dir.join(&root_names[0]);

        std::fs::write(&path, b"encrypted-by-ransomware").unwrap();
        let (tampered, _) = verify_canary(&path);
        assert!(tampered, "内容变化应判定篡改");
        let infos = list_canaries(&dirs);
        let hit = infos.iter().find(|c| c.path == path.display().to_string()).unwrap();
        assert_eq!(hit.state, "已被篡改");
        assert!(hit.is_alert());

        std::fs::remove_file(&path).unwrap();
        let (tampered, _) = verify_canary(&path);
        assert!(tampered, "文件被删除应判定篡改");
        let infos = list_canaries(&dirs);
        let hit = infos.iter().find(|c| c.path == path.display().to_string()).unwrap();
        assert_eq!(hit.state, "已被删除");

        // 主题诱饵被改写同样应判定篡改
        let infos = list_canaries(&dirs);
        let themed = PathBuf::from(
            &infos
                .iter()
                .find(|c| c.category == "用友" && c.ext == "bak")
                .unwrap()
                .path,
        );
        std::fs::write(&themed, b"encrypted-by-ransomware").unwrap();
        assert!(verify_canary(&themed).0, "主题诱饵内容变化应判定篡改");
        let hit = list_canaries(&dirs)
            .into_iter()
            .find(|c| c.path == themed.display().to_string())
            .unwrap();
        assert_eq!(hit.state, "已被篡改");

        // 重新部署后恢复完整内容并回到已布防
        let expected = canaries_per_dir();
        assert_eq!(redeploy_canaries(&dirs), expected);
        let infos = list_canaries(&dirs);
        assert!(infos.iter().all(|c| c.state == "已布防"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

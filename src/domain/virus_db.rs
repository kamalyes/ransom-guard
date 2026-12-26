//! 本地病毒库 / Local malware signature database
//!
//! 由三部分组成：
//! - 文件哈希特征：SHA-256 → 家族 / 严重级别 / 标签，用于进程可执行文件与文件扫描比对
//! - 文本检测规则：命令行 / 路径 / 进程名特征（* ? 通配，大小写不敏感）
//! - 勒索后缀：文件监视命中后缀时与库版本一起展示
//!
//! 库本身持久化在用户数据目录的 virusdb.json，支持在线拉取与本地 CSV / JSON / YAML 导入。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// 单条文件哈希特征
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VirusHashEntry {
    /// 恶意家族（如 LockBit、Emotet），未知时留空
    pub family: String,
    /// Critical / High / Medium / Info
    pub severity: String,
    /// 自由标签（如 ransomware、stealer、c2）
    pub tags: Vec<String>,
}

/// 文本检测规则
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VirusRule {
    pub id: String,
    pub name: String,
    pub family: String,
    pub severity: String,
    /// 匹配目标：cmdline / path / name
    pub target: String,
    /// 匹配模式，支持 * ? 通配，大小写不敏感
    pub pattern: String,
    pub attack: Vec<String>,
    pub description: String,
}

/// 病毒库
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VirusDb {
    /// 库版本标识（导入/更新时写入时间戳或用户自定义）
    pub version: String,
    /// 最近更新时刻（本地时间字符串）
    pub updated_at: String,
    /// 来源说明：内置种子 / 本地导入路径 / 在线 URL / 情报同步
    pub source: String,
    /// SHA-256（小写）→ 特征
    pub hashes: BTreeMap<String, VirusHashEntry>,
    /// 文本规则
    pub rules: Vec<VirusRule>,
    /// 勒索后缀（含点，如 .locked）
    pub ransom_exts: Vec<String>,
    /// 全量库哈希前缀（SHA-256 前 8 字节，升序）；不写入 JSON，单独以二进制文件持久化
    #[serde(skip)]
    pub bulk: Vec<u64>,
}

impl VirusDb {
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty() && self.rules.is_empty()
    }

    pub fn total(&self) -> usize {
        self.hashes.len() + self.rules.len()
    }

    /// 哈希总量（带元数据的哈希 + 全量库）
    pub fn hash_total(&self) -> usize {
        self.hashes.len() + self.bulk.len()
    }

    /// 全量库命中判断（按 SHA-256 前 8 字节二分查找）
    pub fn bulk_contains(&self, sha: &str) -> bool {
        match hash_prefix(sha) {
            Some(k) => self.bulk.binary_search(&k).is_ok(),
            None => false,
        }
    }

    /// 哈希比对（大小写不敏感）：先查带元数据的哈希，再查全量库
    pub fn check_hash(&self, sha: &str) -> Option<VirusHashEntry> {
        let key = sha.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        if let Some(entry) = self.hashes.get(&key) {
            return Some(entry.clone());
        }
        if self.bulk_contains(&key) {
            return Some(VirusHashEntry {
                family: "全量库".into(),
                severity: "High".into(),
                tags: vec!["malwarebazaar".into()],
            });
        }
        None
    }

    /// 家族分布（按条目数降序，截断到 limit）
    pub fn family_stats(&self, limit: usize) -> Vec<(String, usize)> {
        let mut map: BTreeMap<String, usize> = BTreeMap::new();
        for e in self.hashes.values() {
            let key = if e.family.trim().is_empty() {
                "未标注家族".to_string()
            } else {
                e.family.clone()
            };
            *map.entry(key).or_insert(0) += 1;
        }
        let mut list: Vec<(String, usize)> = map.into_iter().collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        list.truncate(limit);
        list
    }

    /// 文本规则匹配：返回命中的规则引用
    pub fn match_rules(&self, cmdline: &str, path: &str, name: &str) -> Vec<&VirusRule> {
        self.rules
            .iter()
            .filter(|r| {
                if r.pattern.trim().is_empty() {
                    return false;
                }
                let hay = match r.target.as_str() {
                    "path" => path,
                    "name" | "process_name" => name,
                    _ => cmdline,
                };
                !hay.is_empty() && wildcard_ci(hay, &r.pattern)
            })
            .collect()
    }

    /// 合并另一个库（哈希与规则以 incoming 覆盖同名项，后缀去重）
    pub fn merge(&mut self, incoming: VirusDb) -> usize {
        let mut added = 0usize;
        for (k, v) in incoming.hashes {
            if self.hashes.insert(k, v).is_none() {
                added += 1;
            }
        }
        for rule in incoming.rules {
            match self.rules.iter_mut().find(|r| r.id == rule.id) {
                Some(slot) => *slot = rule,
                None => {
                    self.rules.push(rule);
                    added += 1;
                }
            }
        }
        for ext in incoming.ransom_exts {
            let e = ext.trim().to_ascii_lowercase();
            if !e.is_empty() && !self.ransom_exts.contains(&e) {
                self.ransom_exts.push(e);
            }
        }
        added
    }

    /// 内置离线库：编译期打包的近 12 个月公开恶意哈希与检测规则
    pub fn seed() -> Self {
        const BUILTIN: &str = include_str!("../../assets/virusdb/seed.json");
        if let Ok(db) = serde_json::from_str::<VirusDb>(BUILTIN) {
            if !db.is_empty() {
                return db;
            }
        }
        Self::minimal_seed()
    }

    /// 极简回退种子：内置 JSON 解析失败时仍保证页面与自检可用
    fn minimal_seed() -> Self {
        let mut hashes = BTreeMap::new();
        // EICAR 反病毒测试文件（业界公开测试样本，不是真实恶意软件）
        hashes.insert(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".to_string(),
            VirusHashEntry {
                family: "EICAR-Test".into(),
                severity: "Info".into(),
                tags: vec!["antivirus-test".into()],
            },
        );
        let rules = vec![
            VirusRule {
                id: "RG-CMD-001".into(),
                name: "删除卷影副本".into(),
                family: "Ransomware".into(),
                severity: "Critical".into(),
                target: "cmdline".into(),
                pattern: "*vssadmin*delete*shadows*".into(),
                attack: vec!["T1490".into()],
                description: "勒索软件常用手法：删除卷影副本以阻断系统还原".into(),
            },
            VirusRule {
                id: "RG-CMD-002".into(),
                name: "关闭系统恢复".into(),
                family: "Ransomware".into(),
                severity: "High".into(),
                target: "cmdline".into(),
                pattern: "*bcdedit*/set*recoveryenabled*no*".into(),
                attack: vec!["T1490".into()],
                description: "关闭 Windows 恢复环境，使受害者无法回滚".into(),
            },
            VirusRule {
                id: "RG-CMD-003".into(),
                name: "禁用防火墙".into(),
                family: "Ransomware".into(),
                severity: "High".into(),
                target: "cmdline".into(),
                pattern: "*netsh*advfirewall*set*state*off*".into(),
                attack: vec!["T1562.004".into()],
                description: "关闭防火墙以便横向移动或外联 C2".into(),
            },
            VirusRule {
                id: "RG-PATH-001".into(),
                name: "临时目录内可执行文件".into(),
                family: "Dropper".into(),
                severity: "Medium".into(),
                target: "path".into(),
                pattern: "/tmp/*.sh".into(),
                attack: vec!["T1059.004".into()],
                description: "临时目录直接执行的脚本，常见于下载器落地阶段".into(),
            },
        ];
        Self {
            version: "seed-1".into(),
            updated_at: String::new(),
            source: "内置种子".into(),
            hashes,
            rules,
            ransom_exts: [
                ".locked", ".encrypted", ".crypt", ".locky", ".wncry", ".ryuk", ".conti",
                ".phobos", ".basta",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            bulk: Vec::new(),
        }
    }
}

/// 取 SHA-256 前 8 字节作为全量库索引键
pub fn hash_prefix(sha: &str) -> Option<u64> {
    let s = sha.trim();
    if s.len() < 16 || !s[..16].chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(&s[..16], 16).ok()
}

/// 通配匹配：支持 * 与 ?，大小写不敏感
pub fn wildcard_ci(hay: &str, pattern: &str) -> bool {
    let hay = hay.to_ascii_lowercase();
    let pattern = pattern.to_ascii_lowercase();
    let hay: Vec<char> = hay.chars().collect();
    let pat: Vec<char> = pattern.chars().collect();
    // 经典回溯式通配匹配
    let (mut h, mut p) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while h < hay.len() {
        if p < pat.len() && (pat[p] == '?' || pat[p] == hay[h]) {
            h += 1;
            p += 1;
        } else if p < pat.len() && pat[p] == '*' {
            star = Some(p);
            mark = h;
            p += 1;
        } else if let Some(sp) = star {
            p = sp + 1;
            mark += 1;
            h = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

/// 单条扫描命中
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VirusHit {
    /// hash / rule
    pub kind: String,
    /// 命中目标：SHA-256 或规则 ID
    pub target: String,
    pub name: String,
    pub family: String,
    pub severity: String,
    pub process: String,
    pub pid: Option<u32>,
    pub detail: String,
    pub attack: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matches_case_insensitive() {
        assert!(wildcard_ci("VSSADMIN.exe delete shadows", "*vssadmin*delete*shadows*"));
        assert!(wildcard_ci("/tmp/a.sh", "/tmp/*.sh"));
        assert!(!wildcard_ci("/var/a.sh", "/tmp/*.sh"));
        assert!(wildcard_ci("abc", "a?c"));
        assert!(!wildcard_ci("abc", "a?d"));
    }

    #[test]
    fn builtin_seed_contains_real_hashes() {
        let db = VirusDb::seed();
        assert!(db.hashes.len() > 1000, "内置库应包含上千条真实哈希，实际 {}", db.hashes.len());
        assert!(db.rules.len() >= 10, "内置规则应不少于 10 条");
        assert!(db.ransom_exts.len() >= 40, "勒索后缀应不少于 40 个");
        assert!(db.version.starts_with("builtin-"));
    }

    #[test]
    fn hash_lookup_is_case_insensitive() {
        let db = VirusDb::seed();
        let hit = db.check_hash("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F");
        assert!(hit.is_some());
        assert!(db.check_hash("").is_none());
    }

    #[test]
    fn seed_rules_match_ransomware_commands() {
        let db = VirusDb::seed();
        let hits = db.match_rules("vssadmin.exe Delete Shadows /All /Quiet", "", "vssadmin");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].attack, vec!["T1490".to_string()]);
    }

    #[test]
    fn merge_counts_new_hashes() {
        let mut db = VirusDb::seed();
        let before = db.hashes.len();
        let mut other = VirusDb::default();
        other.hashes.insert(
            "aa".repeat(32),
            VirusHashEntry {
                family: "Test".into(),
                severity: "High".into(),
                tags: vec![],
            },
        );
        assert_eq!(db.merge(other), 1);
        assert_eq!(db.hashes.len(), before + 1);
    }

    #[test]
    fn family_stats_sorted_by_count() {
        let mut db = VirusDb::default();
        for i in 0..3 {
            db.hashes.insert(
                format!("{:064x}", i),
                VirusHashEntry {
                    family: "LockBit".into(),
                    ..Default::default()
                },
            );
        }
        db.hashes.insert(
            format!("{:064x}", 99),
            VirusHashEntry {
                family: "Emotet".into(),
                ..Default::default()
            },
        );
        let stats = db.family_stats(5);
        assert_eq!(stats[0], ("LockBit".to_string(), 3));
        assert_eq!(stats[1], ("Emotet".to_string(), 1));
    }
}

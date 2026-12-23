//! 按进程聚合的勒索行为评分引擎 / Per-actor ransomware behavior scoring
//!
//! 单条规则（后缀、熵、突发）各自都会误报：解压是批量写入，Cryptomator 是高熵 + 陌生后缀，
//! 备份工具会批量删除。真正的勒索加密会在**同一个进程**上同时留下多类证据。
//! 本引擎借鉴 CryptoDrop / RansomWall 的思路，按「行为主体」（PID，未归因时归入匿名桶）
//! 在滑动窗口内累积指标，并要求**内容证据 + 行为证据**同时成立才判定为勒索：
//!
//! | 指标 | 证据族 | 说明 |
//! |---|---|---|
//! | 格式破坏 | 内容 | 后缀声明格式的魔数被破坏且内容接近随机（`.docx` 不再以 PK 开头） |
//! | 文本随机化 | 内容 | txt / csv / sql 等低熵类型出现随机内容 |
//! | 勒索信 | 内容 | 勒索信命名 + 赎金 / 解密 / 比特币 / onion 等关键词 |
//! | 诱饵篡改 | 内容 + 行为 | 改动 / 删除蜜罐文件 |
//! | 已知勒索后缀 | 行为 | 写入或改名为配置中的勒索后缀 |
//! | 统一陌生后缀 | 行为 | 多个已知格式文件被改名为同一个陌生后缀（可发现未知家族） |
//! | 异地加密 | 行为 | 写出 `X.<新后缀>` 后删除原文件 `X` |
//! | 目录广度 | 行为 | 短时间内跨大量目录写入（仅在已有内容证据时计分） |
//! | 批量删除 | 行为 | 窗口内删除大量不同文件 |
//!
//! 输出只在等级上升时返回一次，避免同一进程反复刷屏。

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::file_probe::{ext_of, is_known_format, Probe};

/// 指标保留窗口
pub const WINDOW: Duration = Duration::from_secs(120);
/// 同时跟踪的行为主体上限（超出时淘汰最久未活动者）
pub const MAX_ACTORS: usize = 4096;
/// 可疑等级阈值
pub const SUSPICIOUS_SCORE: u32 = 35;
/// 勒索等级阈值
pub const RANSOMWARE_SCORE: u32 = 70;

/// 行为主体
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Actor {
    /// 已知 PID（来自 ESF / 驱动，或高置信度推断）
    Pid(u32),
    /// 文件事件未携带 PID 且无法可靠归因
    Unattributed,
}

impl Actor {
    pub fn pid(&self) -> Option<u32> {
        match self {
            Actor::Pid(p) => Some(*p),
            Actor::Unattributed => None,
        }
    }
}

/// 文件操作类型
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    Create,
    Write,
    Rename,
    Delete,
}

/// 一次规范化后的文件操作及其内容证据
#[derive(Clone, Debug)]
pub struct FileOp {
    pub actor: Actor,
    pub kind: OpKind,
    pub path: PathBuf,
    /// 改名目标
    pub target: Option<PathBuf>,
    /// 最终文件（改名取目标）的内容探测结果；删除时为默认值
    pub probe: Probe,
    /// 路径或目标命中诱饵
    pub canary: bool,
    /// 命中配置中的已知勒索后缀
    pub known_ransom_ext: bool,
    /// 主体属于已知良性批量工具（备份 / 同步 / 压缩 / 构建）
    pub benign_actor: bool,
}

impl FileOp {
    pub fn new(actor: Actor, kind: OpKind, path: impl Into<PathBuf>) -> Self {
        Self {
            actor,
            kind,
            path: path.into(),
            target: None,
            probe: Probe::default(),
            canary: false,
            known_ransom_ext: false,
            benign_actor: false,
        }
    }

    /// 操作完成后的最终路径（改名取目标）
    pub fn final_path(&self) -> &Path {
        self.target.as_deref().unwrap_or(&self.path)
    }
}

/// 判定等级
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    #[default]
    None = 0,
    Suspicious = 1,
    Ransomware = 2,
}

/// 指标类型
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Indicator {
    FormatDestroyed,
    TextRandomized,
    RansomNote,
    NoteNameSpread,
    Canary,
    KnownRansomExt,
    UniformNewExt,
    OutOfPlace,
    DirBreadth,
    MassDelete,
    /// 同一进程（或其子进程）刚执行过删卷影 / 关防护 / 清日志等勒索前兆操作
    Precursor,
}

impl Indicator {
    fn label(&self) -> &'static str {
        match self {
            Indicator::FormatDestroyed => "文件格式头被破坏且内容高熵",
            Indicator::TextRandomized => "文本类文件内容被随机化",
            Indicator::RansomNote => "投放勒索信",
            Indicator::NoteNameSpread => "多目录投放同名说明文件",
            Indicator::Canary => "篡改诱饵蜜罐",
            Indicator::KnownRansomExt => "写入已知勒索后缀",
            Indicator::UniformNewExt => "批量改名为统一陌生后缀",
            Indicator::OutOfPlace => "写出新文件后删除原文件（异地加密）",
            Indicator::DirBreadth => "短时间跨大量目录写入",
            Indicator::MassDelete => "批量删除文件",
            Indicator::Precursor => "执行勒索前兆操作（删卷影 / 关防护 / 清日志）",
        }
    }

    /// (单文件分值, 封顶分值)
    fn weight(&self) -> (u32, u32) {
        match self {
            Indicator::FormatDestroyed => (12, 48),
            Indicator::TextRandomized => (8, 32),
            Indicator::RansomNote => (25, 50),
            Indicator::NoteNameSpread => (5, 15),
            Indicator::Canary => (40, 60),
            Indicator::KnownRansomExt => (10, 30),
            Indicator::UniformNewExt => (6, 36),
            Indicator::OutOfPlace => (6, 30),
            Indicator::DirBreadth => (2, 20),
            Indicator::MassDelete => (1, 15),
            Indicator::Precursor => (30, 30),
        }
    }

    fn is_content(&self) -> bool {
        matches!(
            self,
            Indicator::FormatDestroyed
                | Indicator::TextRandomized
                | Indicator::RansomNote
                | Indicator::Canary
        )
    }

    fn is_behavior(&self) -> bool {
        matches!(
            self,
            Indicator::KnownRansomExt
                | Indicator::UniformNewExt
                | Indicator::OutOfPlace
                | Indicator::DirBreadth
                | Indicator::MassDelete
                | Indicator::Canary
                | Indicator::NoteNameSpread
                | Indicator::Precursor
        )
    }
}

/// 引擎给出的判定
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub actor: Actor,
    pub level: Level,
    pub score: u32,
    /// 命中指标及其计数（按分值降序）
    pub indicators: Vec<(Indicator, usize)>,
    /// 证据文件样例
    pub samples: Vec<String>,
    /// 涉及目录数
    pub dirs: usize,
    /// 主体是否为良性批量工具（已降权）
    pub dampened: bool,
}

impl Verdict {
    /// 可读的判定原因
    pub fn reasons(&self) -> String {
        self.indicators
            .iter()
            .map(|(i, n)| format!("{}×{}", i.label(), n))
            .collect::<Vec<_>>()
            .join("；")
    }
}

#[derive(Default)]
struct ActorState {
    /// (时间, 指标, 去重键)
    hits: VecDeque<(Instant, Indicator, String)>,
    keys: HashSet<(Indicator, String)>,
    /// 改名得到的陌生后缀 → 时间序列
    new_exts: HashMap<String, VecDeque<Instant>>,
    /// 新写出 / 改名得到的文件路径（小写）→ 时间，用于识别异地加密
    produced: HashMap<String, Instant>,
    /// 写入涉及的目录 → 时间
    dirs: HashMap<String, Instant>,
    /// 勒索信命名文件名 → 出现目录
    note_names: HashMap<String, HashSet<String>>,
    deletes: VecDeque<Instant>,
    samples: VecDeque<String>,
    last_seen: Option<Instant>,
    reported: Level,
    benign: bool,
}

impl ActorState {
    fn add(&mut self, now: Instant, ind: Indicator, key: impl Into<String>) {
        let key = key.into();
        if self.keys.insert((ind, key.clone())) {
            self.hits.push_back((now, ind, key));
        }
    }

    fn sample(&mut self, path: &Path) {
        let s = path.display().to_string();
        if self.samples.iter().any(|x| *x == s) {
            return;
        }
        self.samples.push_back(s);
        while self.samples.len() > 5 {
            self.samples.pop_front();
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((t, ind, key)) = self.hits.front() {
            if now.saturating_duration_since(*t) <= WINDOW {
                break;
            }
            self.keys.remove(&(*ind, key.clone()));
            self.hits.pop_front();
        }
        self.new_exts.retain(|_, q| {
            while q.front().is_some_and(|t| now.saturating_duration_since(*t) > WINDOW) {
                q.pop_front();
            }
            !q.is_empty()
        });
        self.produced
            .retain(|_, t| now.saturating_duration_since(*t) <= WINDOW);
        self.dirs.retain(|_, t| now.saturating_duration_since(*t) <= WINDOW);
        while self
            .deletes
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > WINDOW)
        {
            self.deletes.pop_front();
        }
        if self.hits.is_empty() {
            self.note_names.clear();
            self.samples.clear();
            self.reported = Level::None;
        }
    }

    fn count(&self, ind: Indicator) -> usize {
        self.hits.iter().filter(|(_, i, _)| *i == ind).count()
    }

    fn evaluate(&self, actor: Actor) -> Verdict {
        let mut counts: HashMap<Indicator, usize> = HashMap::new();
        for (_, ind, _) in &self.hits {
            *counts.entry(*ind).or_default() += 1;
        }
        let has_content = counts.keys().any(|i| i.is_content());
        // 目录广度单独出现时是备份 / 同步的正常特征，仅在已有内容证据时计分
        if !has_content {
            counts.remove(&Indicator::DirBreadth);
        }
        let mut indicators: Vec<(Indicator, usize)> = counts.into_iter().collect();
        let mut raw: u32 = 0;
        for (ind, n) in &indicators {
            let (per, cap) = ind.weight();
            raw += (per.saturating_mul(*n as u32)).min(cap);
        }
        indicators.sort_by(|a, b| {
            let sa = (a.0.weight().0 * a.1 as u32).min(a.0.weight().1);
            let sb = (b.0.weight().0 * b.1 as u32).min(b.0.weight().1);
            sb.cmp(&sa).then(a.0.cmp(&b.0))
        });

        let destroyed = self.count(Indicator::FormatDestroyed);
        let note = self.count(Indicator::RansomNote) > 0;
        // 良性批量工具降权；但格式破坏大量出现或投放勒索信时不再信任其身份（可能被注入 / 冒名）
        let dampened = self.benign && destroyed < 5 && !note;
        let score = if dampened { raw / 2 } else { raw };

        let content_files: usize = indicators
            .iter()
            .filter(|(i, _)| i.is_content())
            .map(|(_, n)| *n)
            .sum();
        let has_behavior = indicators.iter().any(|(i, _)| i.is_behavior() && *i != Indicator::Canary);
        let canary = indicators.iter().any(|(i, _)| *i == Indicator::Canary);
        // 诱饵只与「加密类」佐证组合才直接定性；批量删除 / 目录广度 / 同名文件扩散属于弱信号
        let canary_corroborated = indicators.iter().any(|(i, _)| {
            matches!(
                i,
                Indicator::FormatDestroyed
                    | Indicator::TextRandomized
                    | Indicator::RansomNote
                    | Indicator::KnownRansomExt
                    | Indicator::UniformNewExt
                    | Indicator::OutOfPlace
            )
        });

        // 分值路径要求真实的加密内容特征；诱饵本身只能走下方的「诱饵 + 加密佐证」路径
        let encrypted_content = indicators.iter().any(|(i, _)| {
            matches!(
                i,
                Indicator::FormatDestroyed | Indicator::TextRandomized | Indicator::RansomNote
            )
        });
        let ransomware = score >= RANSOMWARE_SCORE
            && encrypted_content
            && (has_behavior || content_files >= 5 || note)
            || (canary && canary_corroborated && !dampened);
        let level = if ransomware {
            Level::Ransomware
        } else if score >= SUSPICIOUS_SCORE {
            Level::Suspicious
        } else {
            Level::None
        };
        Verdict {
            actor,
            level,
            score,
            indicators,
            samples: self.samples.iter().cloned().collect(),
            dirs: self.dirs.len(),
            dampened,
        }
    }
}

fn lower(path: &Path) -> String {
    path.display().to_string().to_lowercase()
}

/// 勒索行为评分引擎
#[derive(Default)]
pub struct RansomBehaviorEngine {
    actors: HashMap<Actor, ActorState>,
}

impl RansomBehaviorEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// 当前跟踪的主体数
    pub fn actor_count(&self) -> usize {
        self.actors.len()
    }

    /// 主体退出时释放状态（PID 可能被复用）
    pub fn forget(&mut self, actor: Actor) {
        self.actors.remove(&actor);
    }

    /// 查看某主体的当前评分（不影响上报状态）
    pub fn peek(&self, actor: Actor) -> Option<Verdict> {
        self.actors.get(&actor).map(|s| s.evaluate(actor))
    }

    /// 记录勒索前兆（命令行规则命中）：作为该主体的先验行为证据，不单独产生判定
    pub fn prime(&mut self, actor: Actor, key: &str, now: Instant) {
        if self.actors.len() >= MAX_ACTORS && !self.actors.contains_key(&actor) {
            self.evict(now);
        }
        let st = self.actors.entry(actor).or_default();
        st.prune(now);
        st.last_seen = Some(now);
        st.add(now, Indicator::Precursor, key.to_string());
    }

    /// 记录一次文件操作；等级上升时返回判定
    pub fn record(&mut self, op: &FileOp, now: Instant) -> Option<Verdict> {
        if self.actors.len() >= MAX_ACTORS && !self.actors.contains_key(&op.actor) {
            self.evict(now);
        }
        let st = self.actors.entry(op.actor).or_default();
        st.prune(now);
        st.last_seen = Some(now);
        st.benign |= op.benign_actor;

        let final_path = op.final_path().to_path_buf();
        let final_key = lower(&final_path);
        let mut evidence = false;

        if op.canary {
            st.add(now, Indicator::Canary, lower(&op.path));
            evidence = true;
        }
        if op.kind != OpKind::Delete {
            if op.probe.format_destroyed {
                st.add(now, Indicator::FormatDestroyed, final_key.clone());
                evidence = true;
            }
            if op.probe.text_randomized {
                st.add(now, Indicator::TextRandomized, final_key.clone());
                evidence = true;
            }
            if op.known_ransom_ext {
                st.add(now, Indicator::KnownRansomExt, final_key.clone());
                evidence = true;
            }
            if let Some(parent) = final_path.parent() {
                let dir = lower(parent);
                if op.probe.ransom_note() {
                    st.add(now, Indicator::RansomNote, dir.clone());
                    evidence = true;
                }
                if op.probe.note_name {
                    if let Some(name) = final_path.file_name().and_then(|n| n.to_str()) {
                        let dirs = st.note_names.entry(name.to_lowercase()).or_default();
                        dirs.insert(dir.clone());
                        if dirs.len() >= 3 {
                            st.add(now, Indicator::NoteNameSpread, format!("{}|{}", name.to_lowercase(), dir));
                        }
                    }
                }
                st.dirs.insert(dir.clone(), now);
                if st.dirs.len() >= 5 {
                    st.add(now, Indicator::DirBreadth, dir);
                }
            }
            st.produced.insert(final_key.clone(), now);
        }

        match op.kind {
            OpKind::Rename => {
                if let Some(target) = &op.target {
                    let src_ext = ext_of(&op.path);
                    let dst_ext = ext_of(target);
                    if let (Some(src), Some(dst)) = (src_ext.as_deref(), dst_ext.as_deref()) {
                        // 已知格式 → 陌生后缀：`a.docx` → `a.docx.x7k2` 或 `a.docx` → `a.x7k2`
                        if src != dst && is_known_format(src) && !is_known_format(dst) {
                            let q = st.new_exts.entry(dst.to_string()).or_default();
                            q.push_back(now);
                            if q.len() >= 3 {
                                st.add(now, Indicator::UniformNewExt, final_key.clone());
                                evidence = true;
                            }
                        }
                    }
                }
            }
            OpKind::Delete => {
                st.deletes.push_back(now);
                let src = lower(&op.path);
                // 原文件被删除前，同一主体刚写出过 `原文件名.<后缀>`：异地加密
                let prefix = format!("{src}.");
                let replaced = st
                    .produced
                    .keys()
                    .any(|p| p.starts_with(&prefix) && !is_known_format(p.rsplit('.').next().unwrap_or("")));
                if replaced {
                    st.add(now, Indicator::OutOfPlace, src);
                    evidence = true;
                }
                if st.deletes.len() >= 50 {
                    st.add(now, Indicator::MassDelete, lower(&op.path));
                }
            }
            _ => {}
        }

        if evidence {
            st.sample(&final_path);
        }
        if st.hits.is_empty() {
            return None;
        }
        let verdict = st.evaluate(op.actor);
        if verdict.level > st.reported {
            st.reported = verdict.level;
            return Some(verdict);
        }
        None
    }

    /// 清理长时间无活动的主体
    pub fn prune(&mut self, now: Instant) {
        self.actors.retain(|_, st| {
            st.prune(now);
            st.last_seen
                .map(|t| now.saturating_duration_since(t) <= WINDOW)
                .unwrap_or(false)
        });
    }

    fn evict(&mut self, now: Instant) {
        self.prune(now);
        if self.actors.len() < MAX_ACTORS {
            return;
        }
        if let Some(oldest) = self
            .actors
            .iter()
            .min_by_key(|(_, st)| st.last_seen)
            .map(|(a, _)| *a)
        {
            self.actors.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::detect::file_probe::{probe_bytes, random_bytes};

    fn enc(path: &str, seed: u64) -> Probe {
        probe_bytes(Path::new(path), &random_bytes(8192, seed))
    }

    fn rename(actor: Actor, from: &str, to: &str, seed: u64) -> FileOp {
        let mut op = FileOp::new(actor, OpKind::Rename, from);
        op.target = Some(PathBuf::from(to));
        op.probe = enc(to, seed);
        op
    }

    #[test]
    fn in_place_encryption_with_unknown_extension_is_ransomware() {
        // 未知家族：不在后缀列表中，靠格式破坏 + 统一陌生后缀判定
        let mut e = RansomBehaviorEngine::new();
        let t0 = Instant::now();
        let actor = Actor::Pid(4242);
        let mut verdicts = Vec::new();
        for i in 0..12u64 {
            let dir = format!("/Users/a/Documents/p{}", i % 4);
            let from = format!("{dir}/file{i}.docx");
            let to = format!("{from}.qz7x1");
            if let Some(v) = e.record(&rename(actor, &from, &to, i + 1), t0 + Duration::from_millis(i * 50)) {
                verdicts.push(v);
            }
        }
        let last = verdicts.last().expect("should escalate");
        assert_eq!(last.level, Level::Ransomware);
        assert_eq!(last.actor.pid(), Some(4242));
        assert!(last.indicators.iter().any(|(i, _)| *i == Indicator::FormatDestroyed));
        assert!(last.indicators.iter().any(|(i, _)| *i == Indicator::UniformNewExt));
        assert!(!last.samples.is_empty());
        // 等级不再上升时不重复上报
        assert!(e
            .record(&rename(actor, "/Users/a/x.pdf", "/Users/a/x.pdf.qz7x1", 99), t0 + Duration::from_secs(2))
            .is_none());
    }

    #[test]
    fn out_of_place_encryption_with_ransom_note_is_ransomware() {
        let mut e = RansomBehaviorEngine::new();
        let t0 = Instant::now();
        let actor = Actor::Pid(77);
        let mut level = Level::None;
        let note = "All your files are encrypted. To decrypt, pay bitcoin. Tor: xyz.onion";
        for d in 0..3u64 {
            let dir = format!("/srv/share/dept{d}");
            let mut op = FileOp::new(actor, OpKind::Create, format!("{dir}/README_RESTORE.txt"));
            op.probe = probe_bytes(Path::new(&format!("{dir}/README_RESTORE.txt")), note.as_bytes());
            if let Some(v) = e.record(&op, t0) {
                level = level.max(v.level);
            }
            for i in 0..3u64 {
                let orig = format!("{dir}/ledger{i}.xlsx");
                let mut w = FileOp::new(actor, OpKind::Create, format!("{orig}.enc8"));
                w.probe = enc(&format!("{orig}.enc8"), d * 10 + i + 1);
                if let Some(v) = e.record(&w, t0 + Duration::from_millis(10)) {
                    level = level.max(v.level);
                }
                let del = FileOp::new(actor, OpKind::Delete, orig);
                if let Some(v) = e.record(&del, t0 + Duration::from_millis(20)) {
                    level = level.max(v.level);
                }
            }
        }
        assert_eq!(level, Level::Ransomware);
        let v = e.peek(actor).unwrap();
        assert!(v.indicators.iter().any(|(i, _)| *i == Indicator::OutOfPlace));
        assert!(v.indicators.iter().any(|(i, _)| *i == Indicator::RansomNote));
    }

    #[test]
    fn unzip_and_builds_do_not_alert() {
        let mut e = RansomBehaviorEngine::new();
        let t0 = Instant::now();
        let actor = Actor::Pid(500);
        // 解压 500 个合法 docx / png（魔数正确、高熵），跨很多目录
        for i in 0..500u64 {
            let name = if i % 2 == 0 {
                format!("/tmp/out/d{}/f{i}.docx", i % 40)
            } else {
                format!("/tmp/out/d{}/f{i}.png", i % 40)
            };
            let mut data = if i % 2 == 0 { b"PK\x03\x04".to_vec() } else { vec![0x89, b'P', b'N', b'G'] };
            data.extend(random_bytes(4096, i + 1));
            let mut op = FileOp::new(actor, OpKind::Create, &name);
            op.probe = probe_bytes(Path::new(&name), &data);
            assert!(e.record(&op, t0 + Duration::from_millis(i)).is_none());
        }
        // 构建产物：大量低熵源码写入 + 清理删除
        let build = Actor::Pid(501);
        for i in 0..300u64 {
            let name = format!("/proj/target/gen/m{i}.rs");
            let mut op = FileOp::new(build, OpKind::Write, &name);
            op.probe = probe_bytes(Path::new(&name), "fn main() { println!(\"hi\"); }\n".repeat(40).as_bytes());
            op.benign_actor = true;
            assert!(e.record(&op, t0).is_none());
            assert!(e.record(&FileOp::new(build, OpKind::Delete, &name), t0).is_none());
        }
        assert!(e.peek(actor).map(|v| v.level).unwrap_or(Level::None) == Level::None);
    }

    #[test]
    fn user_encryption_tools_and_archives_stay_below_ransomware() {
        // 用户主动 7z 加密：生成合法 .7z（魔数正确）后删除原文件 —— 不应判勒索
        let mut e = RansomBehaviorEngine::new();
        let t0 = Instant::now();
        let actor = Actor::Pid(600);
        for i in 0..40u64 {
            let orig = format!("/Users/a/Docs/r{i}.docx");
            let out = format!("{orig}.7z");
            let mut data = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
            data.extend(random_bytes(4096, i + 3));
            let mut w = FileOp::new(actor, OpKind::Create, &out);
            w.probe = probe_bytes(Path::new(&out), &data);
            assert!(e.record(&w, t0).is_none());
            let _ = e.record(&FileOp::new(actor, OpKind::Delete, &orig), t0);
        }
        assert_ne!(e.peek(actor).map(|v| v.level), Some(Level::Ransomware));
    }

    #[test]
    fn benign_tool_is_dampened_but_not_blindly_trusted() {
        let t0 = Instant::now();
        // 少量格式破坏的良性工具：降权，不判勒索
        let mut e = RansomBehaviorEngine::new();
        let actor = Actor::Pid(700);
        for i in 0..4u64 {
            let mut op = rename(actor, &format!("/d/a{i}.pdf"), &format!("/d/a{i}.pdf.bak9z"), i + 1);
            op.benign_actor = true;
            let _ = e.record(&op, t0);
        }
        let v = e.peek(actor).unwrap();
        assert!(v.dampened);
        assert_ne!(v.level, Level::Ransomware);
        // 冒名良性进程大规模破坏格式：不再降权，判定勒索
        for i in 4..12u64 {
            let mut op = rename(actor, &format!("/d/a{i}.pdf"), &format!("/d/a{i}.pdf.bak9z"), i + 1);
            op.benign_actor = true;
            let _ = e.record(&op, t0);
        }
        let v = e.peek(actor).unwrap();
        assert!(!v.dampened);
        assert_eq!(v.level, Level::Ransomware);
    }

    #[test]
    fn canary_plus_corroboration_escalates_immediately() {
        let mut e = RansomBehaviorEngine::new();
        let t0 = Instant::now();
        let actor = Actor::Pid(900);
        let mut op = FileOp::new(actor, OpKind::Write, "/Users/a/Documents/.ransomguard_canary_ab_01.docx");
        op.canary = true;
        let v = e.record(&op, t0).unwrap();
        assert_eq!(v.level, Level::Suspicious);
        let v = e
            .record(&rename(actor, "/Users/a/Documents/x.xlsx", "/Users/a/Documents/x.xlsx.k9", 5), t0)
            .unwrap();
        assert_eq!(v.level, Level::Ransomware);
    }

    #[test]
    fn canary_with_only_weak_signals_stays_suspicious() {
        // 归档工具删除了诱饵并批量删除原文件：没有任何加密特征，不应直接判勒索
        let mut e = RansomBehaviorEngine::new();
        let t0 = Instant::now();
        let actor = Actor::Unattributed;
        let mut op = FileOp::new(actor, OpKind::Delete, "/d/.ransomguard_canary_ab_01.docx");
        op.canary = true;
        let _ = e.record(&op, t0);
        for i in 0..80u64 {
            let _ = e.record(&FileOp::new(actor, OpKind::Delete, format!("/d/f{i}.docx")), t0);
        }
        // 第二个诱饵也被删除：分值达到 70，但仍无加密特征
        let mut op = FileOp::new(actor, OpKind::Delete, "/d/.ransomguard_canary_ab_02.xlsx");
        op.canary = true;
        let _ = e.record(&op, t0);
        let v = e.peek(actor).unwrap();
        assert!(v.score >= RANSOMWARE_SCORE);
        assert_eq!(v.level, Level::Suspicious);
    }

    #[test]
    fn precursor_speeds_up_confirmation_but_never_decides_alone() {
        let t0 = Instant::now();
        // 无前兆：3 个格式破坏 + 统一陌生后缀 = 36 + 18 = 54，仅可疑
        let mut plain = RansomBehaviorEngine::new();
        let a = Actor::Pid(10);
        for i in 0..3u64 {
            let _ = plain.record(&rename(a, &format!("/d/a{i}.pdf"), &format!("/d/a{i}.pdf.zz1"), i + 1), t0);
        }
        assert_eq!(plain.peek(a).unwrap().level, Level::Suspicious);
        // 有前兆（刚执行 vssadmin delete shadows）：同样 3 个文件即确认勒索
        let mut primed = RansomBehaviorEngine::new();
        primed.prime(a, "vssadmin delete shadows", t0);
        assert_eq!(primed.peek(a).unwrap().level, Level::None);
        let mut level = Level::None;
        for i in 0..3u64 {
            if let Some(v) = primed.record(&rename(a, &format!("/d/a{i}.pdf"), &format!("/d/a{i}.pdf.zz1"), i + 1), t0) {
                level = v.level;
            }
        }
        assert_eq!(level, Level::Ransomware);
        // 前兆 + 批量删除（无加密内容）不判勒索
        let mut e = RansomBehaviorEngine::new();
        e.prime(a, "wbadmin delete catalog", t0);
        for i in 0..200u64 {
            let _ = e.record(&FileOp::new(a, OpKind::Delete, format!("/d/x{i}.log")), t0);
        }
        assert_ne!(e.peek(a).unwrap().level, Level::Ransomware);
    }

    #[test]
    fn evidence_expires_after_window() {
        let mut e = RansomBehaviorEngine::new();
        let t0 = Instant::now();
        let actor = Actor::Pid(1000);
        for i in 0..3u64 {
            let _ = e.record(&rename(actor, &format!("/d/a{i}.pdf"), &format!("/d/a{i}.pdf.zz1"), i + 1), t0);
        }
        assert!(e.peek(actor).unwrap().score > 0);
        e.prune(t0 + WINDOW + Duration::from_secs(1));
        assert_eq!(e.actor_count(), 0);
    }
}

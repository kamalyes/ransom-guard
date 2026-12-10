//! 蜜罐诱饵信息 / Honeypot canary info

/// 单个诱饵文件的展示信息
#[derive(Clone, Debug, Default)]
pub struct CanaryInfo {
    /// 诱饵完整路径
    pub path: String,
    /// 所属监控目录
    pub dir: String,
    /// 文件名
    pub name: String,
    /// 扩展名
    pub ext: String,
    /// 文件大小（字节）
    pub size: u64,
    /// 是否位于隐藏诱饵子目录
    pub nested: bool,
    /// 隐藏子目录名（非隐藏目录为空）
    pub nested_dir: String,
    /// 诱饵分类：通用 / 数据库 / Redis / Kafka / ClickHouse / 中间件 / 金蝶 / 用友
    pub category: String,
    /// 状态：已布防 / 已被篡改 / 已被删除 / 访问触发 / 攻击已拦截
    pub state: String,
    /// 最近一次访问/攻击诱饵的进程名
    pub last_process: String,
    /// 最近一次访问/攻击诱饵的进程 PID
    pub last_pid: Option<u32>,
    /// 最近一次访问/攻击进程的路径或命令行摘要
    pub last_process_detail: String,
    /// 最近一次操作：读取访问 / 写入 / 改名 / 删除 / 已拦截等
    pub last_action: String,
    /// 最近一次访问/攻击时间（YYYY-MM-DD HH:MM:SS）
    pub last_time: String,
    /// 累计被访问/攻击次数
    pub hit_count: u32,
}

impl CanaryInfo {
    /// 是否处于异常状态（被篡改 / 被删除 / 触发访问 / 攻击已拦截）
    pub fn is_alert(&self) -> bool {
        self.state != "已布防"
    }

    /// 记录一次访问/攻击溯源信息
    pub fn record_hit(
        &mut self,
        pid: Option<u32>,
        process: &str,
        detail: &str,
        action: &str,
        time: &str,
    ) {
        let p = process.trim();
        self.last_process = if p.is_empty() {
            "未知进程".to_string()
        } else {
            p.to_string()
        };
        self.last_pid = pid;
        self.last_process_detail = detail.trim().to_string();
        self.last_action = action.trim().to_string();
        self.last_time = time.to_string();
        self.hit_count = self.hit_count.saturating_add(1);
    }

    /// 展示用的攻击进程标签，例如 `powershell.exe (PID 8888)`
    pub fn attacker_label(&self) -> String {
        if self.last_process.is_empty() {
            return "暂无访问记录".to_string();
        }
        match self.last_pid {
            Some(pid) => format!("{} (PID {pid})", self.last_process),
            None => self.last_process.clone(),
        }
    }

    /// 最近访问/攻击时间（紧凑展示 MM-DD HH:MM:SS）
    pub fn short_time(&self) -> String {
        let t = self.last_time.as_str();
        if t.len() >= 19 {
            t[5..].to_string()
        } else {
            t.to_string()
        }
    }

    /// 攻击阶段与 ATT&CK 技术映射（用于溯源展示与报告导出）
    pub fn attack_phase(&self) -> (&'static str, &'static str) {
        let act = self.last_action.as_str();
        if self.state == "已被删除"
            || self.state == "已被篡改"
            || self.state == "攻击已拦截"
            || act.contains("写入")
            || act.contains("改名")
            || act.contains("删除")
            || act.contains("拦截")
        {
            ("数据破坏 / 勒索", "T1486")
        } else if matches!(
            self.category.as_str(),
            "数据库" | "Redis" | "Kafka" | "ClickHouse" | "中间件" | "金蝶" | "用友"
        ) {
            ("凭据 / 数据收集", "T1552")
        } else if self.hit_count > 0 {
            ("诱饵访问 / 探测", "T1005")
        } else {
            ("未触发", "")
        }
    }

    /// 溯源风险级别：3 破坏类 / 2 数据收集类 / 1 探测类 / 0 未触发
    pub fn trace_risk(&self) -> u8 {
        match self.attack_phase().1 {
            "T1486" => 3,
            "T1552" => 2,
            "T1005" => 1,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_hit_tracks_attacker_and_count() {
        let mut c = CanaryInfo {
            path: "/tmp/x".into(),
            state: "已布防".into(),
            ..Default::default()
        };
        assert!(!c.is_alert());
        assert_eq!(c.attacker_label(), "暂无访问记录");
        c.state = "已被篡改".into();
        c.record_hit(
            Some(8888),
            "powershell.exe",
            "powershell -enc ...",
            "写入",
            "2026-12-19 10:00:00",
        );
        assert!(c.is_alert());
        assert_eq!(c.last_pid, Some(8888));
        assert_eq!(c.attacker_label(), "powershell.exe (PID 8888)");
        assert_eq!(c.short_time(), "12-19 10:00:00");
        assert_eq!(c.hit_count, 1);
        c.record_hit(None, "", "", "读取访问", "2026-12-19 10:01:00");
        assert_eq!(c.last_process, "未知进程");
        assert_eq!(c.hit_count, 2);
    }

    #[test]
    fn attack_phase_maps_action_and_category() {
        let mut c = CanaryInfo::default();
        assert_eq!(c.attack_phase().0, "未触发");
        assert_eq!(c.trace_risk(), 0);
        c.category = "Redis".into();
        c.state = "访问触发".into();
        c.hit_count = 1;
        c.last_action = "读取访问".into();
        assert_eq!(c.attack_phase(), ("凭据 / 数据收集", "T1552"));
        assert_eq!(c.trace_risk(), 2);
        c.state = "已被删除".into();
        c.last_action = "删除".into();
        assert_eq!(c.attack_phase(), ("数据破坏 / 勒索", "T1486"));
        assert_eq!(c.trace_risk(), 3);
        let mut generic = CanaryInfo::default();
        generic.category = "通用".into();
        generic.state = "访问触发".into();
        generic.hit_count = 1;
        assert_eq!(generic.attack_phase(), ("诱饵访问 / 探测", "T1005"));
    }
}

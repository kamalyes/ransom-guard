//! 新手引导步骤 / Onboarding steps

#[allow(unused_imports)]
use crate::ui::*;

/// 首次启动引导的单个步骤：每一步自动切换到对应页面，边看边学
pub(in crate::ui) struct OnboardStep {
    pub(in crate::ui) tab: Tab,
    pub(in crate::ui) title: &'static str,
    pub(in crate::ui) lead: &'static str,
    pub(in crate::ui) points: [&'static str; 3],
}

pub(in crate::ui) const ONBOARDING_STEPS: [OnboardStep; 5] = [
    OnboardStep {
        tab: Tab::Home,
        title: "欢迎使用 Ransom Guard",
        lead: "一套开箱即用的终端勒索防护：实时监控、行为判定、自动处置与取证留痕。",
        points: [
            "首页盾牌告诉你现在是否安全，一键扫描、一键处理；专业页面在左侧「高级功能」",
            "首次启动即自动布防，无需额外配置就能开始防护",
            "所有处置动作都会写入审计日志，可随时追溯",
        ],
    },
    OnboardStep {
        tab: Tab::Canaries,
        title: "第一道防线 · 蜜罐诱饵",
        lead: "程序会在监控目录里布置随机命名的诱饵文件，正常软件不会碰它们。",
        points: [
            "诱饵被写入、改名或删除，立即判定为勒索行为",
            "结合勒索后缀与目录内批量改名 / 删除突发做二次确认",
            "诱饵与校验值全部本地生成，不联网、不上传",
        ],
    },
    OnboardStep {
        tab: Tab::Alerts,
        title: "第二道防线 · 行为告警",
        lead: "每条告警都带 ATT&CK 编号、证据链与处置建议，避免「只报不解释」。",
        points: [
            "自动关联同进程、父子进程与时间相邻事件，还原攻击链",
            "严重告警可触发全屏锁定、自动取证与自动处置",
            "支持一键导出告警与取证包，便于复盘与上报",
        ],
    },
    OnboardStep {
        tab: Tab::Process,
        title: "第三道防线 · 处置与恢复",
        lead: "选中可疑进程即可冻结或结束；挂起是可逆的，先止损再判断。",
        points: [
            "挂起进程（SIGSTOP）立即阻断加密与外联，并保留内存现场",
            "结束进程需二次确认，且校验进程镜像，避免 PID 复用误杀",
            "可封禁 C2 出站 IP，并按 TTL 自动解封",
        ],
    },
    OnboardStep {
        tab: Tab::Settings,
        title: "配置与商用支持",
        lead: "按业务调整监控范围与处置策略，保存后立即生效。",
        points: [
            "监控目录 / 勒索后缀 / 突发阈值均可自定义",
            "自动挂起与自动结束互斥，可按风险偏好选择",
            "商用授权、定制开发与私有化部署请在 GitHub Issues 留言",
        ],
    },
];

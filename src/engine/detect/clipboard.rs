//! 剪贴板钱包地址调包检测（对标卡巴斯基 / ESET 防剪贴板劫持、火绒剪贴板保护）/ Clipper detection
//!
//! 剪贴板劫持木马（Clipper）盯着剪贴板，发现用户复制了加密货币钱包地址，立刻换成攻击者的地址，
//! 用户粘贴转账时钱就进了攻击者口袋；勒索团伙也用它截留赎金之外的资金。
//! 判定：剪贴板里的同类钱包地址在 1.5 秒内被换成另一个地址——人不可能这么快连续复制两个地址。
//! 只识别整段内容恰好是一个钱包地址的情况，不读取、不记录其他剪贴板内容。

use std::time::{Duration, Instant};

/// 调包判定窗口
pub const SWAP_WINDOW: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coin {
    Bitcoin,
    Ethereum,
    Tron,
    Monero,
    Litecoin,
}

impl Coin {
    pub fn label(self) -> &'static str {
        match self {
            Coin::Bitcoin => "比特币",
            Coin::Ethereum => "以太坊 / USDT(ERC20)",
            Coin::Tron => "波场 / USDT(TRC20)",
            Coin::Monero => "门罗币",
            Coin::Litecoin => "莱特币",
        }
    }
}

fn base58(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l'))
}

fn bech32_body(s: &str) -> bool {
    s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='z') && !matches!(c, '1' | 'b' | 'i' | 'o'))
}

/// 整段文本是否恰好是一个钱包地址
pub fn classify(text: &str) -> Option<Coin> {
    let s = text.trim();
    let n = s.len();
    if !(26..=110).contains(&n) || s.contains(char::is_whitespace) {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x") {
        return (hex.len() == 40 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(Coin::Ethereum);
    }
    let low = s.to_ascii_lowercase();
    if low == s || s.to_ascii_uppercase() == s {
        if let Some(body) = low.strip_prefix("bc1") {
            return ((39..=59).contains(&n) && bech32_body(body)).then_some(Coin::Bitcoin);
        }
        if let Some(body) = low.strip_prefix("ltc1") {
            return ((39..=64).contains(&n) && bech32_body(body)).then_some(Coin::Litecoin);
        }
    }
    if !base58(s) {
        return None;
    }
    match s.as_bytes()[0] {
        b'1' | b'3' if (26..=35).contains(&n) => Some(Coin::Bitcoin),
        b'T' if n == 34 => Some(Coin::Tron),
        b'L' | b'M' if (26..=34).contains(&n) => Some(Coin::Litecoin),
        b'4' | b'8' if n == 95 => Some(Coin::Monero),
        _ => None,
    }
}

/// 一次调包
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    pub coin: Coin,
    pub original: String,
    pub replaced: String,
    pub elapsed: Duration,
}

/// 地址只显示首尾，告警里便于核对又不完整泄露
pub fn mask(addr: &str) -> String {
    let n = addr.chars().count();
    if n <= 12 {
        return addr.to_string();
    }
    let head: String = addr.chars().take(6).collect();
    let tail: String = addr.chars().skip(n - 6).collect();
    format!("{head}…{tail}")
}

impl Swap {
    pub fn title(&self) -> &'static str {
        "剪贴板中的钱包地址被调包"
    }

    /// 首尾字符与原地址相同：攻击者特意生成的「形似」地址，肉眼更难发现
    pub fn lookalike(&self) -> bool {
        let (a, b) = (self.original.as_bytes(), self.replaced.as_bytes());
        a.len() > 8 && b.len() > 8 && a[..4] == b[..4] && a[a.len() - 4..] == b[b.len() - 4..]
    }

    pub fn detail(&self, restored: bool) -> String {
        format!(
            "复制的{}地址 {} 在 {:.1} 秒内被换成 {}{} | 有剪贴板劫持木马在运行：{}千万不要用粘贴的地址转账，\
             先结束可疑进程并做一次全盘查杀",
            self.coin.label(),
            mask(&self.original),
            self.elapsed.as_secs_f32(),
            mask(&self.replaced),
            if self.lookalike() { "（首尾字符刻意做得一样）" } else { "" },
            if restored { "已把剪贴板恢复为你复制的地址，" } else { "" },
        )
    }

    pub fn attack(&self) -> Vec<String> {
        vec!["T1115".into()]
    }
}

/// 跟踪最近一次复制的钱包地址
#[derive(Debug, Default)]
pub struct Watcher {
    last: Option<(Coin, String, Instant)>,
}

impl Watcher {
    /// 剪贴板内容变化时调用
    pub fn changed(&mut self, text: &str, at: Instant) -> Option<Swap> {
        let addr = text.trim();
        let Some(coin) = classify(addr) else {
            self.last = None;
            return None;
        };
        let prev = self.last.replace((coin, addr.to_string(), at));
        let (pc, pa, pt) = prev?;
        let elapsed = at.saturating_duration_since(pt);
        if pc != coin || pa == addr || elapsed > SWAP_WINDOW {
            return None;
        }
        // 原地址保留为「最近复制」：木马反复调包时仍以用户复制的为准
        self.last = Some((pc, pa.clone(), pt));
        Some(Swap { coin, original: pa, replaced: addr.to_string(), elapsed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BTC: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    const BTC2: &str = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
    const ETH: &str = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e";
    const ETH2: &str = "0x742d1111111111111111111111111111f44e";

    #[test]
    fn recognizes_common_wallet_addresses() {
        assert_eq!(classify(BTC), Some(Coin::Bitcoin));
        assert_eq!(classify("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), Some(Coin::Bitcoin));
        assert_eq!(classify("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), Some(Coin::Bitcoin));
        assert_eq!(classify(ETH), Some(Coin::Ethereum));
        assert_eq!(classify("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"), Some(Coin::Tron));
        assert_eq!(classify("LdP8Qox1VAhCzLJNqrr74YovaWYyNBUWvL"), Some(Coin::Litecoin));
        let xmr = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
        assert_eq!(classify(xmr), Some(Coin::Monero));
    }

    #[test]
    fn ordinary_text_is_not_an_address() {
        for t in [
            "hello world",
            "https://example.com/very/long/path/to/something",
            "0x742d35Cc6634C0532925a3b844Bc454e4438f44",
            "550e8400-e29b-41d4-a716-446655440000",
            "ThisIsAVeryLongIdentifierName123456",
            "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
        ] {
            assert_eq!(classify(t), None, "{t}");
        }
    }

    #[test]
    fn fast_same_coin_replacement_is_a_swap() {
        let mut w = Watcher::default();
        let t0 = Instant::now();
        assert_eq!(w.changed(BTC, t0), None);
        let s = w.changed(BTC2, t0 + Duration::from_millis(120)).expect("应判为调包");
        assert_eq!((s.coin, s.original.as_str()), (Coin::Bitcoin, BTC));
        assert!(s.detail(true).contains("已把剪贴板恢复"));
        // 恢复后木马再次调包：仍以用户复制的地址为准
        let again = w.changed(BTC2, t0 + Duration::from_millis(400)).expect("再次调包");
        assert_eq!(again.original, BTC);
    }

    #[test]
    fn slow_or_cross_coin_copies_are_normal() {
        let mut w = Watcher::default();
        let t0 = Instant::now();
        w.changed(BTC, t0);
        assert_eq!(w.changed(BTC2, t0 + Duration::from_secs(3)), None, "隔几秒复制另一个地址是正常操作");
        assert_eq!(w.changed(ETH, t0 + Duration::from_millis(3100)), None, "换了币种");
        assert_eq!(w.changed("普通文字", t0 + Duration::from_millis(3200)), None);
        assert_eq!(w.changed(ETH, t0 + Duration::from_millis(3300)), None, "前一条不是地址");
    }

    #[test]
    fn masks_and_lookalikes() {
        assert_eq!(mask(ETH), "0x742d…38f44e");
        let s = Swap { coin: Coin::Ethereum, original: ETH.into(), replaced: ETH2.into(), elapsed: Duration::from_millis(80) };
        assert!(s.lookalike());
    }
}

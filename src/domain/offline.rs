//! 离线内存载体 / Offline memory carriers

/// 内存载体类型
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierKind {
    Hibernation,
    PageFile,
    SwapFile,
    CrashDump,
    MiniDump,
    WerDump,
    SleepImage,
    SwapImage,
}

impl CarrierKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hibernation => "休眠文件",
            Self::PageFile => "页面文件",
            Self::SwapFile => "交换文件",
            Self::CrashDump => "完整崩溃转储",
            Self::MiniDump => "小型转储",
            Self::WerDump => "WER 崩溃转储",
            Self::SleepImage => "休眠镜像",
            Self::SwapImage => "交换镜像",
        }
    }

    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::Hibernation => "hiberfil",
            Self::PageFile => "pagefile",
            Self::SwapFile => "swapfile",
            Self::CrashDump => "memory_dmp",
            Self::MiniDump => "minidump",
            Self::WerDump => "wer_dump",
            Self::SleepImage => "sleepimage",
            Self::SwapImage => "swap_image",
        }
    }
}

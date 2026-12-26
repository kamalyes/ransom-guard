# 关机后（无内存）恢复能力评估与实现方案

> 场景：机器已关机、蓝屏重启或进程已退出，内存镜像拿不到，只剩磁盘
> 目标：判断还能不能拿到密钥/解密，并把能自动化的部分落到本工具里

## 1 结论先行

| 情形 | 能否恢复 | 现实依据 |
|---|---|---|
| 休眠关机（hibernate），`hiberfil.sys` 仍在 | 很可能可以 | 休眠文件是完整内存镜像的压缩副本，Volatility 3 已支持现代 Windows 的转换层 |
| 蓝屏且**未重启**，`MEMORY.DMP` 完整转储可保存 | 很可能可以 | 完整转储含进程内存，可直接跑密钥扫描 |
| 干净关机，`pagefile.sys` / `swapfile.sys` 保留 | 有机会但要碰运气 | Windows 默认不启用「关机清除页面文件」策略，页面文件可能残留旧会话数据 |
| macOS 关闭 FileVault，`/var/vm/sleepimage` 与 swapfile 可读 | 有机会 | 明文可读时可离线扫描；开启 FileVault 后随卷加密 |
| 密钥只在内存、进程退出即销毁（如 NotPetya 写完 README 调 `CryptDestroyKey`） | 不能 | 本地既无内存也无落盘密钥，只能依赖攻击者密钥库或执法缴获 |
| 认证加密（AEAD）且 nonce 不复用 | 不能 | 已知明文攻击不会泄漏 keystream，缺少数学抓手 |
| 家族存在算法缺陷（Hive 的 keystream 重复、Phobos 弱随机、STOP 离线密钥） | 可能可以 | 属「已知明文 / 密钥库」模型，不依赖内存 |

一句话：**关机后能不能救，取决于密钥有没有留在磁盘上的内存载体里，或家族本身有没有算法缺陷；不取决于算力**

## 2 磁盘上的内存载体

### Windows

| 载体 | 默认路径 | 说明 |
|---|---|---|
| 休眠文件 | `C:\hiberfil.sys` | 完整内存的压缩副本，价值最高；`powercfg /h off` 或启用「关机清除页面文件」策略时会被清零 |
| 页面文件 | `C:\pagefile.sys` | 换出的匿名内存页；默认策略下关机不清零 |
| 交换文件 | `C:\swapfile.sys` | UWP/系统交换用，体量小 |
| 完整崩溃转储 | `C:\Windows\MEMORY.DMP` | 蓝屏时生成，含内核与用户态内存 |
| 小型转储 | `C:\Windows\Minidump\*.dmp` | 约 256 KB，只有线程栈，基本无密钥价值 |
| WER 转储 | `%LOCALAPPDATA%\CrashDumps` | 应用崩溃时的进程转储，常被忽略但含进程内存 |

### macOS

| 载体 | 默认路径 | 说明 |
|---|---|---|
| 休眠镜像 | `/var/vm/sleepimage` | 等价于 Windows 休眠文件；FileVault 开启时随卷加密 |
| 交换文件 | `/var/vm/swapfile*` | 关闭 FileVault 时可读 |
| 崩溃报告 | `~/Library/Logs/DiagnosticReports` | 调用栈为主，密钥价值低 |

### 采集纪律

1. 先做整盘镜像（写保护器），后续分析全部在镜像副本上进行，避免破坏证据
2. 不要在原盘上运行解密、修复或重建索引类操作
3. 系统文件被占用时用卷影副本或离线挂载读取
4. 权限：Windows 需管理员，macOS 需 root；读取失败要在报告中写明，不要静默跳过

## 3 业界手工处理流程

1. **保全**：断电隔离 → 整盘镜像 → 记录时间线与关机方式（休眠 / 干净关机 / 蓝屏）
2. **取内存载体**：`hiberfil.sys`、`pagefile.sys`、`MEMORY.DMP`、`/var/vm/*`、WER 转储
3. **格式转换**：`hiberfil` 需先解压为 raw 镜像（Volatility 3 转换层 / `imagecopy`），否则按原始字节扫描会漏
4. **密钥扫描**：aeskeyfind / CryKeX / rsakeyfind 思路，按 AES 密钥扩展、ChaCha sigma 常量、RSA ASN.1 结构定位
5. **验证式解密**：拿到的密钥必须能解出可识别明文头（ZIP / PDF / SQLite / MZ 等）才算成功
6. **无密钥时换模型**：家族识别（ID Ransomware / No More Ransom Crypto Sheriff，2 个样本 + 勒索信）→ 匹配厂商或执法密钥库；同时检查 VSS 快照、Time Machine、云版本历史
7. **兜底**：备份恢复优先于任何解密尝试，3-2-1 备份是唯一稳定解

## 4 案例对照

| 家族 / 事件 | 年份 | 关键事实 | 对「关机后恢复」的含义 |
|---|---|---|---|
| NotPetya | 2017 | AES-128 文件密钥由 RSA-2048 封装，写完勒索信即 `CryptDestroyKey`；MFT 用 Salsa20 | 本地无内存即无解，只能靠攻击者私钥 |
| Hive | 2021-2022 | 文件密钥由 master key 派生，keystream 重复拼接且只加密前 1 MiB | 已知明文可在数学上还原 master key，**完全不需要内存** |
| Phobos | 2019-2023 | 随机源混用 QPC / GetTickCount / PID / TID，熵约 51 bit | 可 GPU 暴力，但仍属 PoC 级，需要可约束的观测粒度 |
| BlackCat / ALPHV | 2023 | 加密实现无明显缺陷，密钥在攻击者侧 | 唯一现实路径是执法渗透取得受害者专属密钥 |
| LockBit | 2024 | 同上；Operation Cronos 缴获 2500+ 密钥并通过 No More Ransom 分发 | 属「密钥库匹配」模型，不是本地取证模型 |
| STOP / Djvu | 2019- | 部分变种使用可离线匹配的密钥 | 命中厂商解密器即可解，命中率取决于变种 |

## 5 本工具的实现方案（按优先级）

### P0 离线内存载体扫描（已实现）

- 代码：`src/services/offline.rs`；入口：响应记录页「内存取证与密钥提取」卡片的「关机后恢复」按钮
- 自动探测 `hiberfil.sys`、`pagefile.sys`、`swapfile.sys`、`MEMORY.DMP`、`Minidump\*.dmp`、`%LOCALAPPDATA%\CrashDumps\*.dmp`，以及 macOS 的 `/var/vm/sleepimage` 与 `/var/vm/swapfile*`
- 复用现有 `keyscan` 流式扫描（单文件 2 GiB 硬上限），单次扫描总量限 4 GiB，超限载体标记为跳过而不静默忽略
- 命中后按（算法 + 密钥）去重并直接进入现有「试解 + 明文结构校验」链路，只有解出可识别明文头才算恢复成功
- 报告 `offline/report.json` 逐条写明：路径、载体类型、体积、是否可读、实际扫描字节、命中数与未命中原因；权限不足（Windows 需管理员 / macOS 需 root）、不存在、为空、体积过小都会写入 `note`
- 限制：`hiberfil.sys` 为压缩格式，本模块按原始字节扫描，未实现 Volatility 的转换层解压，命中率低于先解压再扫描的方案

### P1 已知明文与 keystream 复用检测（已实现）

- 代码：`src/engine/recovery/keystream.rs`；入口：响应记录页「已知明文 / keystream 复用」卡片，或命令行 `--keystream --plain <明文> --cipher <密文>`
- 用户提供「明文 + 对应密文」样本（同一文件的历史版本即可），推导 `keystream = 明文 XOR 密文`
- 头部偏移自动尝试 0 / 16 / 12 / 8 / 24 / 32 字节，也可用 `--skip` 指定；选命中文件最多的偏移作为结论
- 对 CTR / OFB / RC4 / 重复密钥 XOR：同目录其它密文用 keystream 解出头部后必须通过明文结构校验才计入命中，命中即整批解出到 `keystream/recovered`（不覆盖原始密文）
- 重复密钥 XOR 会识别 keystream 周期（最多 256 字节）并循环应用，因此可覆盖超过已知明文长度的文件
- 对 ECB：统计 16 字节块重复率（`ecb_stat` / `scan_ecb`），只对高熵且非明文的候选判定，至少 2 个重复块才报
- 对 CBC：按首块分组检测 IV 复用（`scan_iv_reuse`），要求高熵、非明文、首块非全零，至少 2 个文件相同才报
- 报告 `keystream/report.json`：keystream 长度与周期、采用偏移、扫描数、每个命中文件的格式 / 置信度 / 依据 / 明文预览 / 已恢复字节，以及 ECB 与 IV 线索
- 限制：认证加密（GCM 等）nonce 不复用时无法得到 keystream；一次性 keystream 只能覆盖已知明文的长度；ECB 重复块只说明「疑似 ECB」，不能单独还原明文

### P2 家族识别与解密器匹配（已实现）

- 代码：`src/engine/detect/family.rs`；入口：响应记录页「家族识别与解密器匹配」卡片，或命令行 `--family [--dir 目录] [--package]`
- 采集加密后缀、勒索信文件名与勒索信正文片段，按证据加权打分，输出候选家族与可复核证据
- 内置 9 个公开可核实的家族：STOP/Djvu（Emsisoft 离线解密器）、LockBit（执法密钥库）、BlackCat/ALPHV（FBI 工具）、Hive（FBI 密钥 + keystream 缺陷）、Conti（泄露密钥）、Phobos/Dharma（无通用公开解密器）、Ryuk（无）、WannaCry（wanakiwi）、REvil（万能密钥已失效）
- 结论只写现实可用的路径：有公开解密器 / 需走执法密钥库 / 只能靠备份与快照，不承诺无解家族可以解
- 一键打包待提交样本：勒索信副本、每文件 512 KiB 头部、`manifest.json`（原始路径 / 体积 / 头部 SHA-256 / 家族候选）与 Crypto Sheriff 提交说明
- 报告 `families/report.json`；单一后缀不足以下结论，需同时满足得分阈值与「后缀或勒索信」实质证据
- 限制：特征库是静态内置表，新家族需更新代码；改名后的勒索信与随机后缀会降低命中率，此时转向样本研判渠道

### P3 备份与快照检查（已实现）

- 代码：`src/engine/recovery/backup.rs`；入口：响应记录页「备份与快照检查」卡片，或命令行 `--backup-check [--dir 目录]`
- macOS：调用 `tmutil listlocalsnapshots /` 枚举 Time Machine 本地快照并解析时间戳
- Windows：通过 `Get-CimInstance Win32_ShadowCopy` 枚举卷影副本（「以前的版本」数据源），兼容单对象与数组两种 JSON 输出
- 云同步目录：检测 iCloud Drive、OneDrive（含 macOS `Library/CloudStorage` 挂载）、Dropbox、坚果云、Google Drive，并给出各服务版本历史入口
- 只读检查，不创建 / 删除 / 修改快照；命令不可用或无权限时把原因写入报告 `probe_note`
- 结论按「本地快照 → 云版本历史 → 外部备份」排序，快照可用时明确提示先还原、不要先跑解密或写入原盘
- 报告 `backups/report.json`：平台、检查命令、失败原因、监控目录、快照列表（类型 / 时间 / 设备）、云目录与结论
- 限制：不直接执行还原（避免误覆盖），只给出可用性与操作入口；VSS 枚举在无管理员权限时可能失败，此时以提示为准

### 批量解密并行化（已实现）

- 代码：`cryptorecover::decrypt_batch` / `decrypt_batch_from_state`；入口：响应记录页「批量解密（多线程）」按钮
- 找到一条已验证的解密链后，**同批次文件默认共用该链**，跳过再次搜索，直接整文件解密
- 线程模型：按文件并行（线程数 = CPU 并行度，上限 8），round-robin 分片，每个 worker 独立打开文件、独立产出
- 输出命名带序号前缀（如 `0007_report.xlsx.locked.recovered`），避免同目录重名互相覆盖；单文件失败不中断整批
- 统计写入输出目录 `batch.json`：总文件数、成功 / 失败数、写出字节数、线程数、复用链、错误清单
- 性能要点：AES-NI 是主要加速来源，瓶颈通常在磁盘顺序读与每文件打开开销；大文件按块切分的进一步并行未实现
- 工程约束：单文件读取上限 512 MiB（避免一次性读入超大文件），超出部分不在本批次处理

## 6 能力边界（不可行清单）

- 暴力破解 AES-256 / ChaCha20：搜索空间 2^256，不可行
- 冷启动 DRAM 提取：DDR4/DDR5、内存加密与快速衰减下基本失效
- SSD/NVMe 上已被 TRIM 与 GC 回收的 pagefile 旧数据：分钟级清零，写保护器也拦不住控制器内部操作
- FileVault / BitLocker 已锁定且无恢复密钥时读取卷内 `sleepimage` / `hiberfil`：拿到的是密文
- 对 modern AEAD（GCM / Poly1305）做已知明文攻击：nonce 不复用时不泄漏 keystream
- 指望厂商解密器覆盖所有家族：只覆盖有密钥或有算法缺陷的家族

## 7 验收标准

- P0：构造含 AES 密钥扩展的模拟 `hiberfil` / `pagefile` 样本，能自动发现并解出测试密文，报告字段完整；无权限路径给出明确状态而不是静默跳过
  - 当前状态：5 个单测覆盖「模拟 hiberfil 命中 AES-128/256 密钥扩展」「跨载体同密钥去重」「预算不足标记跳过」「报告字段完整」「缺失载体写入明确 note」；「解出测试密文」由 `cryptorecover` 的单测与端到端测试覆盖
- P1：自造 CTR 复用 keystream 的两个文件，能由一对已知明文恢复 keystream 并解密另一个文件
  - 当前状态：已实现并用单测验证（CTR keystream 复用命中 ZIP 明文并逐字节还原、重复密钥 XOR 周期识别与全长恢复、ECB 重复块识别、IV 复用识别、相同明文 / 过短输入拒绝）
- 批量：同批次 50 个文件，单链复用解密，校验全量 SHA-256 与耗时，线程数可配且不超预算
  - 当前状态：单测覆盖 6 个文件并行解密 + 1 个缺失文件失败不中断、明文逐字节一致、`batch.json` 统计；50 文件规模与耗时对比尚未做基准测试
- P2：构造含 `.djvu` 与 `_readme.txt` 的目录，应输出 STOP/Djvu 候选与 Emsisoft 解密器建议，并可打包样本
  - 当前状态：已实现并用单测验证（STOP/Djvu 后缀 + 勒索信正文命中、Phobos 判定为无公开解密器、未知目录不误报、样本包生成 manifest 与 2 个头部样本）
- P3：快照枚举输出可解析，云目录只在真实存在时提示，三态结论可区分
  - 当前状态：已实现并用单测验证（tmutil 输出解析、VSS JSON 单对象 / 数组解析、云目录仅在存在时命中、快照 / 云 / 备份三态结论）；真实机器上 `--backup-check` 可输出快照数与报告路径

## 8 参考

- Volatility 3 官方（hiberfil 转换层）：https://volatilityfoundation.org/the-2023-volatility-plugin-contest-results-are-in/
- hiberfil 结构与实践：https://www.forensicxlab.com/blog/hibernation · https://artefacts.help/windows_hiberfilsys.html
- Windows「关机清除页面文件」策略：https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-LocalPoliciesSecurityOptions
- Lest We Remember（aeskeyfind 原始论文）：https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman.pdf
- Attacking Key Management in Ransomware（IEEE IT Professional 2020）：https://doi.org/10.1109/MITP.2020.2977285
- SSD TRIM 取证影响：https://arxiv.org/pdf/2307.10192.pdf
- NIST SP 800-88 Rev.1（Cryptographic Erase）：https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r1.pdf
- SWGDE macOS 取证技术说明（/var/vm）：https://www.swgde.org/documents/published-complete-listing/13-f-002-swgde-mac-os-x-tech-notes/
- Apple Platform Security（FileVault 卷密钥）：https://help.apple.com/pdf/security/en_US/apple-platform-security-guide.pdf
- CrowdStrike NotPetya 分析：https://www.crowdstrike.com/blog/petrwrap-ransomware-technical-analysis-triple-threat-file-encryption-mft-encryption-credential-theft/
- Hive 解密论文：https://arxiv.org/pdf/2202.08477v1.pdf
- CERT Polska Breaking Phobos：https://cert.pl/en/posts/2023/02/breaking-phobos/
- Emsisoft STOP/Djvu 解密说明：https://www.emsisoft.com/en/ransomware-decryption/howtos/emsisoft_howto_stopdjvu.pdf
- No More Ransom / Crypto Sheriff 流程：https://www.europol.europa.eu/cms/sites/default/files/documents/nmr_-_public_version.pdf
- FBI 瓦解 BlackCat：https://www.bleepingcomputer.com/news/security/fbi-disrupts-blackcat-ransomware-operation-creates-decryption-tool/
- LockBit 密钥分发：https://www.nationalcrimeagency.gov.uk/news/lockbit-leader-unmasked-and-sanctioned
- Intel AES-NI 性能：https://www.intel.ph/content/www/us/en/developer/articles/technical/advanced-encryption-standard-instructions-aes-ni.html

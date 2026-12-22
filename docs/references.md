# 参考文档

macOS EDR 架构方案与能力迁移的外部参考来源，按用途分类；链接访问日期：2026-12-19

## 1 Apple 官方文档与规范

| 文档 | 链接 | 用途 |
|---|---|---|
| EndpointSecurity Framework | [developer.apple.com/documentation/endpointsecurity](https://developer.apple.com/documentation/endpointsecurity) | ESF 客户端、NOTIFY / AUTH 事件 |
| Endpoint Security entitlement | [com.apple.developer.endpoint-security.client](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client) | ESF 权限申请与配置 |
| System Extensions | [developer.apple.com/documentation/systemextensions](https://developer.apple.com/documentation/systemextensions) | 系统扩展安装、激活与管理 |
| Network Extension | [developer.apple.com/documentation/networkextension](https://developer.apple.com/documentation/networkextension) | 网络过滤、DNS 代理、流量阻断 |
| Network Extension entitlement | [com.apple.developer.networking.networkextension](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension) | NE 权限配置 |
| Security Framework · SecCode | [developer.apple.com/documentation/security/seccode](https://developer.apple.com/documentation/security/seccode) | 代码签名与身份校验 |
| Notarizing macOS software | [developer.apple.com/documentation/security/notarizing-macos-software-before-distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) | 公证流程 |
| ServiceManagement · SMAppService | [developer.apple.com/documentation/servicemanagement/smappservice](https://developer.apple.com/documentation/servicemanagement/smappservice) | 登录项与后台服务注册 |
| File System Events | [developer.apple.com/documentation/coreservices/file_system_events](https://developer.apple.com/documentation/coreservices/file_system_events) | FSEvents 目录监控 |
| Unified Logging | [developer.apple.com/documentation/os/logging](https://developer.apple.com/documentation/os/logging) | 统一日志补充采集 |
| Apple Platform Security Guide | [support.apple.com/guide/security/welcome/web](https://support.apple.com/guide/security/welcome/web) | SIP、TCC、签名信任链总览 |
| Apple Deployment Guide | [support.apple.com/guide/deployment/welcome/web](https://support.apple.com/guide/deployment/welcome/web) | MDM、PPPC 与设备管理 |
| Apple XNU（libproc 头文件等） | [github.com/apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) | `proc_info.h`、`libproc.h` 接口定义 |
| macOS launchd 入门（归档文档） | [developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/Introduction.html](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/Introduction.html) | LaunchDaemon / LaunchAgent 机制 |

## 2 参考开源项目

| 项目 | 仓库 / 文档 | 借鉴点 |
|---|---|---|
| Velociraptor | [GitHub](https://github.com/Velocidex/velociraptor) · [文档](https://docs.velociraptor.app/docs/overview/) | 单二进制 Agent、VQL 与事件 Artifact、采集/检测/响应解耦、离线取证包 |
| osquery | [GitHub](https://github.com/osquery/osquery) · [文档](https://osquery.readthedocs.io/en/stable/) | 端侧统一状态表模型 |
| Fleet | [GitHub](https://github.com/fleetdm/fleet) · [文档](https://fleetdm.com/docs) | osquery 设备管理与策略下发 |
| OpenEDR | [GitHub](https://github.com/ComodoSecurity/openedr) | Windows 端点检测响应架构 |
| Tracee | [GitHub](https://github.com/aquasecurity/tracee) · [文档](https://aquasecurity.github.io/tracee/latest/) | 运行时行为检测与规则引擎（macOS 对应 ESF） |
| Tetragon | [GitHub](https://github.com/cilium/tetragon) · [文档](https://tetragon.io/docs/) | 可观测性与运行时防护 |
| Falco | [GitHub](https://github.com/falcosecurity/falco) · [文档](https://falco.org/docs/) | 运行时威胁检测规则 |
| Wazuh | [GitHub](https://github.com/wazuh/wazuh) · [文档](https://documentation.wazuh.com/current/index.html) | Agent/Manager/Indexer/Dashboard 分层与 Active Response |
| Elastic Detection Rules | [GitHub](https://github.com/elastic/detection-rules) · [Elastic Security 文档](https://www.elastic.co/guide/en/security/current/index.html) | 检测规则、告警时间线与 ATT&CK 视图 |
| CrowdSec | [GitHub](https://github.com/crowdsecurity/crowdsec) · [场景格式](https://docs.crowdsec.net/docs/log_processor/scenarios/format/) · [概念](https://docs.crowdsec.net/docs/next/concepts/) | leaky bucket 行为场景（capacity / leakspeed / distinct / blackhole / groupby）与 Decision（带 TTL）+ Bouncer 封禁模型 |
| Security Onion | [GitHub](https://github.com/Security-Onion-Solutions/securityonion) · [文档](https://docs.securityonion.net/) | 一体化安全分析平台 |
| Canarytokens | [GitHub](https://github.com/thinkst/canarytokens) · [在线服务](https://canarytokens.org/) | 诱饵 Token 与触发告警 |
| HoneyWire | [GitHub](https://github.com/andreicscs/honeywire) · [项目介绍](https://kitploit.com/en/tools/github/andreicscs/honeywire) | 文件 Tripwire 传感器、SHA-256 完整性校验与高保真诱饵告警 |
| Elastic DCART | [Elastic Security 文档](https://www.elastic.co/guide/en/security/current/index.html) · [熵分析说明](https://www.elastic.co/blog/ransomware-testing-with-elastic-endpoint-security) | 基于 Shannon 熵的文件加密判定（0–8.0） |
| Santa | [GitHub](https://github.com/northpolesec/santa) · [规则文档](https://santa.dev/concepts/rules.html) | macOS 二进制授权规则模型（Binary / Team ID / Signing ID / Certificate / CDHash）、规则优先级与 ESF 事件驱动 |
| OpenCanary | [GitHub](https://github.com/thinkst/opencanary) · [文档](https://opencanary.readthedocs.io/) | 多协议蜜罐守护进程 |
| TheHive | [GitHub](https://github.com/TheHive-Project/TheHive) · [文档](https://docs.strangebee.com/thehive/) | 安全事件案件管理与证据归档模型 |
| osquery | [GitHub](https://github.com/osquery/osquery) · [文档](https://osquery.readthedocs.io/) | 端点表格式查询与本地威胁狩猎 |
| Shuffle | [GitHub](https://github.com/Shuffle/Shuffle) · [文档](https://shuffler.io/docs) | SOAR Playbook 编排 |
| Tracecat | [GitHub](https://github.com/TracecatHQ/tracecat) · [文档](https://docs.tracecat.com/) | 开源 SOAR 与自动化响应 |
| TheHive | [GitHub](https://github.com/TheHive-Project/TheHive) · [文档](https://docs.strangebee.com/thehive/) | 安全事件案件管理 |
| DFIR-IRIS | [GitHub](https://github.com/dfir-iris/iris-web) · [文档](https://docs.dfir-iris.org/) | 事件响应与案件协作 |
| OpenCTI | [GitHub](https://github.com/OpenCTI-Platform/opencti) · [文档](https://docs.opencti.io/) | 威胁情报与 IOC 关系视图 |
| aeskeyfind | [GitHub](https://github.com/makomk/aeskeyfind) | 用 AES 密钥扩展结构反推内存中的原始密钥（逐字节校验） |
| CryKeX | [GitHub](https://github.com/kholia/crykex) | 跨平台 AES / RSA 密钥搜索与算法判定 |
| rsakeyfind | [GitHub](https://github.com/makomk/rsakeyfind) | 按 ASN.1 DER 结构定位内存中的 RSA 私钥 |
| bulk_extractor | [GitHub](https://github.com/simsong/bulk_extractor) | 面向磁盘镜像的结构特征扫描与特征提取 |
| PhotoRec | [GitHub](https://github.com/cgsecurity/testdisk) | 基于文件魔数表的格式识别（密文被错误重命名时的兜底） |
| Volatility 3 | [GitHub](https://github.com/volatilityfoundation/volatility3) · [文档](https://volatility3.readthedocs.io) | 内存镜像离线分析（进程、句柄、缓存） |
| WinPmem | [GitHub](https://github.com/Velocidex/WinPmem) | Windows 物理内存采集 |
| AVML | [GitHub](https://github.com/microsoft/avml) | Linux 物理内存采集（便携、无依赖） |
| Kaspersky 勒索解密器 | [No Ransom](https://www.nomoreransom.org) · [Kaspersky 工具](https://www.kaspersky.com/downloads/ransomware-decryption-tools) | 先定位算法与 IV 布局，再用明文头验证解密是否成功 |
| Cisco Talos 勒索分析 | [Talos 博客](https://blog.talosintelligence.com/) | 家族级加密流程拆解与解密器验证方法 |
| Volatility 3 hiberfil 转换层 | [插件大赛说明](https://volatilityfoundation.org/the-2023-volatility-plugin-contest-results-are-in/) · [hiberfil 分析](https://www.forensicxlab.com/blog/hibernation) | 现代 Windows 休眠文件解压为 raw 内存镜像，关机后仍可取证 |
| Windows 页面文件策略 | [LocalPoliciesSecurityOptions](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-LocalPoliciesSecurityOptions) | 默认不启用「关机清除页面文件」，pagefile 常保留旧会话数据 |
| Lest We Remember | [USENIX Security 2008](https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman.pdf) | keyfind / aeskeyfind 的密钥检索与 BitLocker TPM 模式分析 |
| Attacking Key Management in Ransomware | [IEEE IT Professional](https://doi.org/10.1109/MITP.2020.2977285) | 加密期间扫描内存可取对称密钥，实测解密 NotPetya / WannaCry / LockCrypt |
| Hive 解密论文 | [arXiv 2202.08477](https://arxiv.org/pdf/2202.08477v1.pdf) | keystream 重复 + 仅加密前 1 MiB，已知明文即可还原 master key |
| CERT Polska Breaking Phobos | [分析文章](https://cert.pl/en/posts/2023/02/breaking-phobos/) | 弱随机导致密钥熵约 51 bit，GPU 暴力仍属 PoC |
| CrowdStrike NotPetya 分析 | [技术分析](https://www.crowdstrike.com/blog/petrwrap-ransomware-technical-analysis-triple-threat-file-encryption-mft-encryption-credential-theft/) | 写完勒索信即销毁密钥句柄，关机后本地无解 |
| NIST SP 800-88 Rev.1 | [标准](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r1.pdf) | 无密钥即无恢复路径（Cryptographic Erase） |
| SSD TRIM 取证研究 | [arXiv 2307.10192](https://arxiv.org/pdf/2307.10192.pdf) | TRIM/GC 导致已删除数据分钟级不可恢复 |
| SWGDE macOS 取证说明 | [技术说明](https://www.swgde.org/documents/published-complete-listing/13-f-002-swgde-mac-os-x-tech-notes/) | `/var/vm` 含 swapfile 与 sleepimage，FileVault 2 全卷加密 |
| Apple Platform Security | [指南](https://help.apple.com/pdf/security/en_US/apple-platform-security-guide.pdf) | FileVault 卷密钥与 Secure Enclave 熵绑定，离线破解不可行 |
| No More Ransom / Crypto Sheriff | [Europol 说明](https://www.europol.europa.eu/cms/sites/default/files/documents/nmr_-_public_version.pdf) | 2 个样本 + 勒索信的家族识别与解密器匹配流程 |
| Intel AES-NI | [技术文章](https://www.intel.ph/content/www/us/en/developer/articles/technical/advanced-encryption-standard-instructions-aes-ni.html) | CBC 解密 / CTR 约 1.3 cycles/byte，批量解密的主要加速来源 |

## 3 规则与威胁情报

| 文档 | 链接 | 用途 |
|---|---|---|
| SigmaHQ/sigma | [GitHub](https://github.com/SigmaHQ/sigma) · [文档](https://sigmahq.io/) | 通用 YAML 检测规则规范 |
| MITRE ATT&CK macOS Matrix | [attack.mitre.org/matrices/enterprise/macos](https://attack.mitre.org/matrices/enterprise/macos/) | macOS 攻击技术与检测映射 |
| olafhartong/sysmon-modular | [GitHub](https://github.com/olafhartong/sysmon-modular) | Windows Sysmon 模块化配置参考 |
| SwiftOnSecurity/sysmon-config | [GitHub](https://github.com/SwiftOnSecurity/sysmon-config) | Windows Sysmon 配置参考 |

## 4 行业文章与评测

| 文档 | 链接 | 用途 |
|---|---|---|
| 12 Best Open-Source EDR Tools in 2026 | [heimdalsecurity.com/blog/open-source-edr-tools](https://heimdalsecurity.com/blog/open-source-edr-tools/) | 开源 EDR 工具综述 |
| Top 23 SIEM Open-Source Projects | [libhunt.com/topic/siem](https://www.libhunt.com/topic/siem) | 开源 SIEM 项目概览 |
| Wazuh Platform Overview | [wazuh.com/platform/overview](https://wazuh.com/platform/overview/) | Wazuh XDR/SIEM 组件说明 |
| Velociraptor Overview | [docs.velociraptor.app/docs/overview](https://docs.velociraptor.app/docs/overview/) | VQL 与事件 Artifact 说明 |
| Canary Tokens 项目状态（2026） | [ideaproof.io/open-source/project/canary-tokens](https://ideaproof.io/open-source/project/canary-tokens) | Canarytokens 活跃度与许可证 |
| OpenCanary · PyPI | [pypi.org/project/opencanary](https://pypi.org/project/opencanary/) | 多协议蜜罐简介 |
| Open Source SIEM Tools 对比 | [utmstack.com/open-source-siem-tools](https://utmstack.com/open-source-siem-tools/) | 开源 SIEM 许可证与能力对比 |
| Velociraptor Solution Brief | [Rapid7 PDF](https://www.rapid7.com/globalassets/_pdfs/product-and-service-briefs/velociraptor-solution-brief.pdf) | DFIR 框架能力概述 |

## 5 关键摘录

- Velociraptor：面向端点监控、数字取证与网络响应的开源 DFIR 框架，差异点是 VQL 与持续执行的事件 Artifact
- Wazuh：由 Wazuh agent、Wazuh server（分析告警）、Wazuh indexer（OpenSearch）、Wazuh dashboard 四部分组成
- Canarytokens：约 3.0k GitHub stars，BSD-3-Clause 许可，持续维护，可作为轻量诱饵触发机制参考
- OpenCanary：Python 实现的多协议网络蜜罐守护进程，资源占用低，支持多种告警通知
- Fleet：为 osquery 提供设备管理、策略查询、合规仪表盘与分布式查询

## 6 能力迁移落位

| 参考能力 | 迁移落位 | 实现说明 |
|---|---|---|
| Sigma 规则字段与 ATT&CK 标签 | `rules/{windows,macos}/command.yaml`、`core/detect/schema.rs`、`model/alert.rs` | 规则支持 `attack` 与 Sigma `tags`（`attack.t1490`）并规范化为技术编号；告警、导出、集群协议（`AlertSummary.attack`）与界面统一展示 |
| CrowdSec leaky bucket 场景 | `core/detect/scenario.rs`、`core/watch/manager.rs` | 全局 10 秒突发、目录级批量重命名、目录级批量删除三个场景；支持 capacity、leakspeed、distinct 去重、blackhole 冷却与按目录分组 |
| CrowdSec Decision + Bouncer | `model/decision.rs`、`core/respond/bouncer.rs`、`platform/*/response.rs` | 封禁生成带 TTL 的 Decision 并持久化到 `decisions.json`；到期自动调用平台 `unblock_ip`；同一 IP 续期；UI 支持手动解除与剩余 TTL 展示 |
| Canarytokens / HoneyWire 诱饵完整性 | `core/watch/canary.rs`、`core/util/file.rs` | 目录 token 随机化诱饵文件名与内容；SHA-256 内容指纹校验；触发时区分内容篡改与删除/改名 |
| Elastic DCART 熵分析 | `core/util/file.rs`、`core/watch/manager.rs` | 采样文件前 64KB 计算 Shannon 熵；诱饵事件与勒索后缀告警附带熵值，≥ 7.2 标注疑似已加密 |
| Wazuh / Velociraptor 取证留痕 | `core/audit/log.rs`、`main.rs --verify-audit` | 审计日志逐行 SHA-256 哈希链（覆盖上一行哈希与当前行正文），支持离线校验篡改、删除与重排 |
| Wazuh SCA 策略模型 | `rules/posture/*.yaml`、`core/detect/posture_policy.rs`、`core/detect/posture.rs` | 外置 YAML 定义自检项元数据、平台、严重级别、建议、ATT&CK 标签与启用开关；`condition` 对应判定逻辑；外置缺失时内嵌默认策略兜底 |
| Velociraptor 离线收集 / osquery 狩猎 | `core/collect/offline.rs`、`core/hunt.rs`、`main.rs --collect/--hunt` | `--collect` 输出快照/告警/摘要与 SHA-256 清单；`--hunt` 对快照与告警做关键字检索并标注命中字段，支持 JSON 输出 |
| TheHive 案件清单 | `core/forensics.rs` | 自动取证目录生成结构化 `case.json`，记录告警 ID、目标进程与证据文件 SHA-256 指纹 |
| Santa 二进制授权模型 | `rules/signature/*.yaml`、`model/code_sig.rs`、`platform/mac/signature.rs`、`core/detect/signature_policy.rs`、`core/detect/rules_signature.rs` | 通过 `/usr/bin/codesign` 提取 Identifier / TeamID / SigningID / CDHash / 证书链与叶子证书 SHA-256 并缓存；规则优先级 `binary` > `certificate` > `team_id` > `signing_id` > `cdhash` > `identifier`，同优先级 deny 胜出，支持 `default_action` 白名单模式与通配符；快照与 ESF exec/mmap/auth_exec 复用同一判定，exec 事件自带签名字段时免去 `codesign` 调用 |
| EndpointSecurity 事件流与 AUTH 拦截 | `core/esf.rs`、`core/respond/file_guard.rs`、`platform/mac/esf.rs`、`main.rs --esf-feed` / `--esf-response` | 原生 ESF 需 Apple 特批 entitlement，启动检测并记录状态；通过外部 JSONL 事件流接入 `exec` / `mmap` / `rename` / `write` / `unlink` 与 `auth_*`（含 `auth_exec`），复用签名策略、命令行规则与蜜罐/后缀/熵值检测；AUTH 文件事件按诱饵/勒索后缀策略、`auth_exec` 按代码签名策略返回 allow / deny，由外部客户端内核态强制执行 |
| 云端威胁情报 | `core/intel.rs`、`main.rs --sync-intel`、`model/settings.rs` | IOC 订阅（HTTP(S) / `file://` / 本地文件，JSON / 纯文本）持久化 `intel.json`；VirusTotal / AbuseIPDB 在线信誉查询与 12 小时 TTL 缓存；接入网络 IP 与进程哈希检测 |
| 内存扫描 | `core/memscan.rs`、`core/forensics.rs`、`main.rs --scan-memory` | Windows `ReadProcessMemory` / macOS `mach_vm_read_overwrite` 实时进程内存扫描 + `forensics/` 转储流式扫描；匹配黑名单/情报 IP（ASCII / UTF-16LE）与勒索标记字符串 |
| aeskeyfind / CryKeX / rsakeyfind 密钥反推 | `core/keyscan.rs`、`model/keys.rs` | AES-128/192/256 密钥扩展逐字节反推、ChaCha/Salsa sigma 常量、ASN.1 DER 与 PEM 私钥结构、SM4 FK 常量；结果写 `keys.json` 并在响应记录页打码展示 |
| 解密器验证方法（Talos / Kaspersky） | `core/cryptorecover.rs`、`model/recover.rs` | 用提取到的密钥真实解密候选密文，先按魔数再校验结构字段（ZIP 方法 / 文件名、PDF 版本行 + 对象 + 字典、PNG IHDR、SQLite 页大小、OLE2 扇区位移）拒绝假链；AES 各模式 + ChaCha20 + RC4 + 重复密钥 XOR，支持「头 16 字节存 IV」布局与迭代加深的多层链式恢复（默认 3 层、深度 7 层） |
| PhotoRec 魔数表 | `core/cryptorecover.rs` | 明文格式识别表（含 TAR 257 偏移、MP4 4 偏移），命中才输出恢复结果，避免把随机字节当明文 |
| 关机后磁盘内存载体取证（Volatility / SWGDE / NIST） | `docs/architecture/offline-recovery.md`、`core/keyscan.rs` | 评估 `hiberfil.sys`、`pagefile.sys`、`MEMORY.DMP`、WER 转储、`/var/vm/sleepimage` 与 swapfile 的密钥残留；明确 FileVault / BitLocker、TRIM、AEAD 等不可恢复边界，并给出已知明文与 keystream 复用、VSS/Time Machine 快照优先的落地方案 |
| 平台进程 / 构建缓存上下文（Santa / 论文） | `core/watch/benign.rs`、`core/detect/rules_process.rs`、`core/detect/rules_activity.rs` | 新增 `is_platform_process`、`is_build_tool`、`is_dev_context`、`is_build_cache_path`；Apple / Windows 系统进程不再触发资源类告警，Go 构建缓存与 IDE / 终端启动的临时构建产物跳过临时目录告警；`curl/wget` 规则改为真实下载执行链路判定 |
| 误报分层与时间窗口去重（Falco / Sigma / Elastic / Wazuh） | `core/detect/engine.rs`、`rules_command.rs`、`rules_process.rs`、`rules_activity.rs`、`rules_network.rs` | 告警去重从 PID 改为进程路径 + 10 分钟时间桶；活动指标不再写入 `danger_pids`，避免资源异常被显示为恶意；系统进程 / 构建工具的活动指标与平台进程的情报 IP 命中先过滤 |
| 规则例外与审计（Falco exceptions / Sigma Filters / Elastic / Application Control） | `core/detect/schema.rs`、`core/detect/registry.rs`、`core/detect/rules_command.rs`、`core/esf.rs`、`docs/integration/rules.md` | 新增 `exceptions` YAML 配置：按规则标题、进程名通配符、路径子串、命令行子串匹配，支持 `reason`、`owner`、`expires_at`；过期自动失效，周期检测与 ESF exec 共用；仅含例外文件也可加载 |
| 进程血缘增强（Detection.FYI / Splunk / Mjolnir / Velociraptor） | `core/detect/rules_process.rs` | 新增 Office / PDF / 浏览器异常启动 Shell 或下载器的血缘规则，命中 High + T1204.002 / T1059 |
| 情报地址过滤（covert.io / IOC whitelist） | `core/intel.rs`、`core/detect/rules_network.rs` | 私网、回环、链路本地、组播、IPv6 ULA / link-local 地址不参与威胁情报命中，减少共享内网与本地服务误报 |

## 7 工具链与依赖

| 依赖 | 链接 | 用途 |
|---|---|---|
| egui / eframe | [docs.rs/egui](https://docs.rs/egui) · [docs.rs/eframe](https://docs.rs/eframe) | 当前桌面 UI 框架 |
| notify | [docs.rs/notify](https://docs.rs/notify) | 跨平台文件系统通知（macOS 使用 FSEvents） |
| rusqlite | [docs.rs/rusqlite](https://docs.rs/rusqlite) | SQLite 本地存储（WAL） |
| objc2 | [docs.rs/objc2](https://docs.rs/objc2) | Objective-C / Apple Framework 绑定（ESF / Security 可选路径） |
| windows-sys | [docs.rs/windows-sys](https://docs.rs/windows-sys) | 当前 Windows 平台 API 绑定 |

## 8 检测精度与误报治理参考

检测精度、误报降噪与规则治理参考来源；链接访问日期：2026-12-22

| 文档 | 链接 | 用途 |
|---|---|---|
| Falco Custom Ruleset | [falco.org/docs/concepts/rules/custom-ruleset](https://falco.org/docs/concepts/rules/custom-ruleset/) | 条件过宽导致误报、exceptions 与条件分离、lists / macros、规则优先级 |
| Sigma Filters | [sigmahq.io/docs/meta/filters](https://sigmahq.io/docs/meta/filters) | 独立于规则的 exclusion / inclusion 过滤器，按规则名或 `rules: any` 复用 |
| Elastic: Reduce noise and false positives | [elastic.co/docs/solutions/security/detect-and-alert/reduce-noise-and-false-positives](https://www.elastic.co/docs/solutions/security/detect-and-alert/reduce-noise-and-false-positives) | 调优规则逻辑、rule exception、alert suppression、snooze 四层降噪模型 |
| Elastic Security detection engineering | [elastic.co/cn/blog/elastic-security-detection-engineering](https://www.elastic.co/cn/blog/elastic-security-detection-engineering) | 规则调优、共享例外列表、value list 与噪声规则治理 |
| Wazuh Detection Engineering: Tuning Out Noise Without Going Blind | [hishamtariq.com/blog/wazuh-tuning-alert-noise](https://hishamtariq.com/blog/wazuh-tuning-alert-noise/) | 按规则统计告警量、level-0 child rule、禁止直接删除内置规则、每条 suppression 可审计、CI 回归 fixture |
| Santa Rules | [santa.dev/concepts/rules.html](https://santa.dev/concepts/rules.html) | CDHash / Binary / Signing ID / Certificate / Team ID 优先级、Apple 平台证书内置规则、Compiler / Transitive Allowlist |
| Figma: Rolling Out Santa Without Freezing Productivity | [figma.com/blog/rolling-out-santa-without-freezing-productivity](https://www.figma.com/blog/rolling-out-santa-without-freezing-productivity/) | Team ID / Signing ID 白名单与开发构建放行的工程经验 |
| Velociraptor: Detection Engineering in Incident Response | [docs.velociraptor.app/presentations/2025_auscert-detection-engineering](https://docs.velociraptor.app/presentations/2025_auscert-detection-engineering/) | 进程调用链 `CallChain` 与多 artifact 关联降低误报 |
| osquery Configuration | [osquery.readthedocs.io/en/stable/deployment/configuration](https://osquery.readthedocs.io/en/stable/deployment/configuration/) | 基线快照、differential 查询与端点表模型 |
| Microsoft Defender exclusions overview | [learn.microsoft.com/defender-endpoint/defender-endpoint-exclusions-overview](https://learn.microsoft.com/en-us/defender-endpoint/defender-endpoint-exclusions-overview?view=o365-worldwide) | 排除项是保护缺口，要求最小范围、记录原因与定期复核 |
| Falcon: A Lifecycle-Aware Cross-Stack Ransomware Detector | [arXiv 2612.01011](https://arxiv.org/abs/2612.01011v1) | 单信号检测的误报来源、跨栈生命周期建模、FPR 0.08 与 MTTD 13.8s |
| RansomRadar: Temporal Correlation between Encryption and I/O Behavior | [FSE 2025 PDF](http://www.wingtecher.com/themes/WingTecherResearch/assets/papers/paper_from_25/RansomRadar_FSE25.pdf) · [ACM DOI](https://dl.acm.org/doi/10.1145/3715725) | 两阶段检测：加密候选 16.43% 正常进程误报，时间相关性确认后降至 2.68% |
| On the Effectiveness of Behavior-Based Ransomware Detection | [SecureComm 2020 PDF](https://inoslab.github.io/publication/securecomm20/securecomm20.pdf) | PDF / JPG 等高熵格式导致熵阈值误报，需结合魔数与上下文 |
| Towards a Resilient Machine Learning Classifier: A Case Study of Ransomware Detection | [arXiv 2003.06428](https://arxiv.org/pdf/2003.06428v1) | 正常软件也会批量改名 / 高熵写入，增加 system path 特征提升区分度 |
| ERW-Radar: Adaptive Detection against Evasive Ransomware | [NDSS 2025 PDF](https://www.ndss-symposium.org/wp-content/uploads/2025-349-paper.pdf) | 上下文行为检测、细粒度内容分析、动态检测窗口 |
| Minerva: A File-Based Ransomware Detector | [ACM ASIACCS 2025](https://dl.acm.org/doi/full/10.1145/3708821.3733867) | 文件级行为特征与低误报检测思路 |
| SHIELD: Host-Independent Ransomware Detection | [arXiv 2501.16619](https://arxiv.org/html/2501.16619v3) | 文件系统特征、低误报率评估与未知家族泛化 |
| The Exclusion Ratchet | [arXiv 2608.31062](https://arxiv.org/html/2608.31062v1) | 误报排除项会累积并长期存在，需要过期时间、负责人和审计 |
| SEI: Dealing with Noisy Behavioral Analytics in Detection Engineering | [insights.sei.cmu.edu](https://insights.sei.cmu.edu/blog/dealing-with-noisy-behavioral-analytics-in-detection-engineering/) | 行为分析降噪、调整分析器特异性与过滤良性正例 |
| CSOH: Detection Engineering | [csoh.org/detection-engineering.html](https://csoh.org/detection-engineering.html) | 按严重度设定精度目标、上线前历史回测、按进程 / 服务 / 环境建立基线 |
| Detection.FYI: Potential File Download via a Headless Browser | [detection.fyi](https://detection.fyi/elastic/detection-rules/windows/command_and_control_headless_browser/) | 结合进程 ancestry 与主机角色判断浏览器下载行为，降低自动化与渲染服务误报 |
| Splunk: Office Product Spawned Child Process For Download | [research.splunk.com](https://research.splunk.com/endpoint/f02b64b8-cbea-4f75-bf77-7a05111566b1/) | Office 进程启动子进程下载内容与 LOLBins 检测思路 |
| Mjolnir Security: Detecting Malicious Email Attachment Execution | [intel.mjolnirsecurity.com](https://intel.mjolnirsecurity.com/detect-malicious-attachment-execution) | Office / PDF 阅读器启动 Shell 或脚本宿主的进程血缘信号 |
| covert.io: Collecting and Curating IOC Whitelists | [covert.io](http://www.covert.io/collecting-and-curating-benign-observables-for-threat-intelligence-and-machine-learning/) | 开源情报源混入良性可观测值，需要维护良性 IOC 白名单与过滤特殊地址 |
| Tracebit: Canary Tokens Practical Guide | [tracebit.com/canary-tokens](https://tracebit.com/canary-tokens) | 诱饵保持冷门、匹配邻居文件、记录清单与合法访问 allowlist |
| Safe Allowlist: Secret Scanner False Positives | [safeguard.sh](https://www.safeguard.sh/resources/blog/allowlist-secret-false-positives-without-hiding-real-leaks) | allowlist 需写明原因、设置复查日期、优先修复根因、定期统计数量 |
| Application Control: Handling Exceptions | [thesecurityarchitecturesite.com](https://www.thesecurityarchitecturesite.com/articles/application-control) | 例外需业务理由、负责人、最小范围与强制复核日期 |
| TechTarget: Risk-Based Alerting | [techtarget.com](https://www.techtarget.com/news/Risk-based-alerting-slashes-SOC-noise-when-done-right/836094/) | 结合风险评分与告警优先级降低 SOC 噪声 |
| Elastic Security Labs: AI Alert Triage | [elastic.co/security-labs/blog/ai-alert-triage-auto-close-soc-cases](https://www.elastic.co/security-labs/blog/ai-alert-triage-auto-close-soc-cases) | 自动降噪只适用于中危与高置信良性结论，保留人工复核边界 |
| Netizen: Ransomware Detection as Statistical Inference | [netizen.net](https://www.netizen.net/news/post/8136/ransomware-detection-is-now-a-problem-of-statistical-inference) | 基础概率与不对称代价决定阈值选择，误隔离的代价需纳入设计 |

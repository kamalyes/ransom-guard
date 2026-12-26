# Ransom Guard 概览

- 代码基线：当前工作树，`Cargo.toml` 版本 `0.2.0`，Rust edition 2021；Windows / macOS 双平台，GUI 使用 `eframe 0.27` + `egui 0.27`
- 启动性能：主界面首帧优先，后台采集延迟 1.5 秒、威胁情报自动同步延迟 12 秒、蜜罐部署延迟 800 毫秒并分片让出；`SignaturePolicy::can_deny` 为假时整轮跳过签名检查，避免默认全放行策略为每个进程调用 `codesign`；进程哈希通过 `file_sha256_cached_or_queue` 后台慢速预热；macOS launchd plist 扫描增加 30 秒 TTL 缓存；`--check` 单轮耗时由约 9.8 秒降至约 0.9 秒；外置规则与策略每 15 秒按文件指纹检查变化并热加载，解析失败保留上一版有效规则
- 范围：进程、命令行、服务/7045 事件、TCP 连接、文件系统与诱饵文件六类采集；检测规则（含 ATT&CK 标签）、macOS 代码签名策略（Santa 风格）与自动处置（Decision TTL 封禁）；严重告警自动取证（内存转储 / 调用栈）与钉钉 / 企业微信通知；事件关联流水线（同 PID / 父子进程树 / 同 IP / 文件事件聚合为攻击链）；ESF 外部 JSONL 事件流（`--esf-feed`）与 AUTH 文件操作拦截决策（`--esf-response`）；云端威胁情报（IOC 订阅 + VirusTotal / AbuseIPDB 在线查询）；进程内存与取证转储扫描（`--scan-memory`）；系统补丁扫描 / 安装与自动打补丁（`--patch-scan` / `--patch-install` / 安全自检页 / 自动调度）；egui 深色石板风界面（实时大屏 / 红色预警全屏锁定 / 小守卫宠物），侧栏「蜜罐诱饵」页面可查看 336 个/目录诱饵（含数据库 / Redis / Kafka / ClickHouse / 中间件 / 金蝶 / 用友主题诱饵）的分类、分页、状态与重新部署，「蜜罐访问与攻击溯源」提供攻击者画像、ATT&CK 阶段映射与报告导出；侧栏「威胁情报」页面展示逐源与子源同步明细、IOC 搜索浏览及本地中招排查报告；CLI（`--demo` / `--check` / `--verify-audit` / `--canary-report` / `--sync-intel` / `--intel-check` / `--patch-scan` / `--patch-install` / `--scan-memory` / `--daemon` / `--watchdog`）；P8b 分布式集群（Master PostgreSQL 持久化 / Control 多副本 / Agent outbox / 策略回滚与漂移 / Hunt / 远程命令审批与审计 / 远程面板）；P8c 集群安全与留存（内部 gRPC mTLS、证书 CN 绑定 Agent 与吊销列表/热加载、Control HTTPS、RBAC 查看/操作/审批/管理分离、OIDC JWT/JWKS、保留策略与审计锚点）；macOS 原生 EndpointSecurity helper（`RansomGuardESF`，内核态拒绝未授权写入 / 改名 / 删除）与 Windows minifilter 驱动骨架（`drivers/windows/RansomGuardMinifilter`，需自行构建并完成 Microsoft 驱动签名）
- 只写现在的实现；macOS 原生 ESF 架构见 [macOS EDR 架构方案](architecture/macos-edr.md)，分布式目标见 [分布式架构设计](architecture/distributed.md)
- 路径缩写（只在表格里用）：

| 缩写 | 目录或文件 |
|---|---|
| `main` | `src/main.rs` |
| `lib.rs` | `src/lib.rs` |
| `app/` | `src/app/` |
| `agent/` | `src/agent/` |
| `master/` | `src/master/` |
| `controlapi/` | `src/controlapi/` |
| `protocol/` | `src/domain/` |
| `bin/` | `src/bin/` |
| `proto/` | `proto/` |
| `config/` | `src/config/` |
| `constants/` | `src/domain/constants/` |
| `model/` | `src/domain/` |
| `core/audit/` | `src/services/audit/` |
| `core/collect/` | `src/engine/sensors/collect/` |
| `core/detect/` | `src/engine/detect/` |
| `core/respond/` | `src/engine/respond/` |
| `core/util/` | `src/util/` |
| `core/watch/` | `src/engine/sensors/watch/` |
| `ui` | `src/ui.rs`（含 `src/ui/remote.rs`） |
| `platform/` | `src/platform/` |

## 1 定位与边界

| 项 | 负责 | 不负责 |
|---|---|---|
| Ransom Guard | Windows / macOS 本机进程、命令行、服务与持久化项、TCP 连接、文件系统事件与诱饵文件的实时预警；严重告警自动结束进程、封禁出站 IP；云端威胁情报 IOC 订阅与在线信誉查询；进程内存与取证转储扫描；ESF AUTH 文件操作拦截决策；审计日志与告警导出；P8b 集群提供 Agent 出站长连接与 SQLite outbox 离线补传、Master PostgreSQL 持久化（未配置时内存回退）、策略发布/回滚/漂移、Hunt 分发与分块结果聚合、远程命令审批/TTL/本地护栏、Master 审计哈希链、Control 多副本 HTTP/SSE 边缘与远程面板；P8c 提供内部 mTLS（证书 CN 绑定 agent_id、Control 证书隔离、吊销列表与热加载）、Control HTTPS、RBAC/OIDC 鉴权与主体透传、保留策略与审计锚点 | Windows 内核 minifilter 驱动（提供 WDK 骨架但未附带签名驱动，需自行构建并完成 Microsoft 驱动签名）；原生 macOS ESF 客户端 entitlement（随包 helper 需 Apple 特批签名并以 root 运行，否则回退到 `--esf-feed`）；Master PostgreSQL wire 客户端暂不支持数据库 TLS（`sslmode=disable`）；原生分区/归档与可观测性（指标/日志/Trace、SIEM 导出）未实现；不替代商业杀毒 / EDR |
| Windows 采集 | `platform/win/collect.rs` 调绝对路径 PowerShell 一次采集 `Win32_Process`、`Get-NetTCPConnection`、`Win32_Service`、`Get-WinEvent 7045` | 注册表文件级监控（依赖命令规则与 7045 / 服务检测） |
| macOS 采集 | `platform/mac/{collect,proc,net,plist}.rs` 调 `/bin/ps`、`/usr/sbin/lsof` 采集进程与连接，扫描 `LaunchAgents` / `LaunchDaemons` plist；`platform/mac/signature.rs` 调 `/usr/bin/codesign` 提取代码签名并缓存；`platform/mac/esf.rs` 检测 ESF entitlement 状态；`esf/RansomGuardESF.swift` 为随包分发的原生 ESF helper | 原生 ESF 客户端 entitlement 需 Apple 特批（helper 缺失时回退到 `--esf-feed` 外部事件流）、Network Extension（见架构方案） |

## 2 运行模式

| 模式 | 入口 | 行为 |
|---|---|---|
| 正常运行（GUI） | 无参数 | 启动采集线程（每 2 秒一轮）、文件监控（Windows / macOS 且非演示）与 egui 界面；采集/检测与界面使用单实例锁 `ransom-guard.lock` 与 `ui.lock`（演示与真实窗口不叠加） |
| 后台守护 | `--daemon` | 无界面常驻：使用独立单实例锁 `daemon.lock`，每小时写心跳审计；通常由安装向导 / 脚本通过 Windows 计划任务（SYSTEM，失败重启）或 macOS LaunchDaemon（`KeepAlive`）配合 `--watchdog` 启动 |
| 演示模式 | `--demo` 或设置 `demo=true` | 使用 `core/collect/demo.rs` 内置模拟数据（伪装程序、C2 外联、IIS→MSBuild 异常执行、卷影删除等）；不启动文件监控，不执行真实处置，不写审计日志，不占监控实例锁 |
| 命令行体检 | `--check` | 采集并检测一次后打印 `platform / risk / alerts / procs / conns / warnings` 与告警列表；只读：强制关闭 `auto_kill`、`auto_block_ip`；采集失败退出码 1 |
| 安全沙箱 | `--sandbox [--json]` | 在系统临时目录创建独立样本，启动真实文件监控线程后依次验证诱饵布防、诱饵篡改、批量改名加密、高熵写入、告警产生、文件拦截决策、白名单归因、保险箱副本回滚、真实子进程挂起 / 恢复 / 结束与保活注册；输出十一阶段 pass / fail / skip 报告，全程不触碰真实文件与真实进程，失败退出码 1 |
| 审计校验 | `--verify-audit` | 只读校验 `audit.log` 的 SHA-256 哈希链，输出通过条数或失败行号；通过退出码 0，失败退出码 1 |
| 离线取证包 | `--collect <目录>` | 只读采集并检测一次，写入 `snapshot.json`、`alerts.json`、`summary.txt`、`manifest.json`（含每个文件字节数与 SHA-256）；未指定目录时写入 `<数据目录>/collect-<时间戳>` |
| 本地狩猎 | `--hunt <关键字> [--json]` | 只读采集并检测一次，在进程（PID/名称/路径/命令行）、连接、服务、事件、告警（含 ATT&CK/自动处置）与自检 IOC 中大小写不敏感检索，标注命中字段；`--json` 输出结构化报告 |
| 外部 ESF 事件流 | `--esf-feed <路径>` 或 `RANSOM_GUARD_ESF_FEED`；`--esf-response <路径\|->` | 非演示、非只读模式下后台消费外部已授权 ESF 采集端输出的 JSONL 事件（文件、FIFO 或 `-` 表示 stdin）；`exec` 执行签名策略与命令行规则检测（支持事件自带签名字段），`mmap` 检测可执行内存映射，`rename` / `write` / `unlink` 执行诱饵哈希、勒索后缀与熵值检测；`auth_*`（含 `auth_exec`）事件返回 allow / deny 决策（默认写 stdout，可用 `--esf-response` 指定追加写入文件）；未指定时记录 entitlement 检测状态 |
| 原生 ESF / minifilter | `--esf-native [--json] [--seconds N]`；`--esf-status [--json]` | macOS 启用 `esf_native_enabled` 后拉起随包 `RansomGuardESF`，写 `esf_policy.json` 并由 helper 订阅 `AUTH_OPEN` 写模式 / `AUTH_CREATE` / `AUTH_TRUNCATE` / `AUTH_RENAME` / `AUTH_UNLINK`，命中保险箱 / 诱饵 / 勒索后缀时内核直接拒绝，NDJSON 拦截事件进入「保险箱」告警；Windows 输出 minifilter 服务与 `fltmc` 加载状态，策略由 `scripts/install-minifilter.ps1` 下发 |
| 应急处置 | `--remediate [--dry-run] [--json]` | 结束危险进程、隔离可执行文件（SHA-256 + 原始路径，可恢复 / 删除）、停用 launchd / Windows 服务自启动并回滚保险箱可信副本；演示模式、防护暂停与只读模式拒绝执行，关键系统进程与系统目录自动跳过 |
| 蜜罐溯源报告 | `--canary-report [--json] [--top N]` | 只读聚合蜜罐命中记录：按进程名 + PID 生成攻击者画像（命中次数、涉及分类、最近目标与命令详情）、分类统计、攻击阶段与 ATT&CK 映射（T1486 数据破坏 / T1552 凭据收集 / T1005 诱饵探测）及命中时间线；`--json` 输出完整结构化报告，供告警联动或外部 SIEM 消费 |
| 威胁情报同步 | `--sync-intel` | 按配置同步内置源（MalwareBazaar / ThreatFox / URLhaus / TweetFeed / ThreatFeeds.io）与自定义 `intel_feed_url`，解析 IP / 域名 / URL / SHA-256 并持久化到 `intel.json` 后退出，逐源状态与 ThreatFeeds.io 逐子源成功 / 失败原因写入 `intel.json` 与响应记录；全部失败退出码 1 |
| 本地中招排查 | `--intel-check [--json]` | 采集当前快照并执行检测后，将活跃连接远端 IP、进程命令行文本、可执行文件 SHA-256、已有告警与蜜罐命中与 `intel.json` IOC 比对，输出「未发现本地中招迹象 / 发现 N 项线索」摘要或完整 JSON 报告（线索含来源、目标、进程、ATT&CK 标签与详情） |
| 补丁扫描 | `--patch-scan [--json]` | 调用平台更新接口扫描可用系统更新（macOS `softwareupdate --list` / Windows Update COM），输出总数、标题列表或 JSON；失败退出码 1 |
| 补丁安装 | `--patch-install [--json]` | 调用平台更新接口安装全部可用更新（需管理员 / root 权限），输出安装数量、是否需要重启或 JSON；失败退出码 1 |
| 内存扫描 | `--scan-memory [--pid N] [--json]` | 扫描指定 PID（未指定时扫描快照前 64 个可访问进程与自身进程）及 `forensics/` 下的转储文件，匹配黑名单/情报 IP 与勒索标记字符串；`--json` 输出结构化报告 |
| 已知明文分析 | `--keystream --plain <明文> --cipher <密文> [--scan-dir 目录] [--skip N] [--json]` | 由历史明文与当前密文推导 keystream，自动尝试常见头部偏移，解出同目录复用该 keystream 的密文到 `keystream/recovered`，并输出 ECB 重复块与 IV 复用线索；`--json` 输出完整报告 |
| 家族识别 | `--family [--dir 目录] [--package] [--json]` | 按加密后缀、勒索信文件名与正文片段匹配内置家族库，输出候选家族得分、证据与解密器 / 执法渠道建议；`--package` 打包勒索信与加密文件头部到 `families/samples-<时间戳>/` |
| 备份与快照检查 | `--backup-check [--dir 目录] [--json]` | 只读枚举 Time Machine 本地快照 / VSS 卷影副本，检测云同步目录版本历史入口，按「快照 → 云版本历史 → 外部备份」输出还原优先级建议 |
| DLL 劫持检测 | `--dll-hijack [--dir 目录] [--json]` | 手写 PE 导出表解析：与系统 DLL 同名但不在 System32 / SysWOW64、导出 ≥4 且转发占比 ≥80% 的 proxy DLL 均判为命中；Windows 上补查 Authenticode 签名（未校验时输出 `null`），报告写 `dllhijack/report.json` |
| 登录与开机审计 | `--security-audit [--json]` | 读取开机时刻与运行时长、在线会话、最近登录 / 开关机记录与失败登录次数（macOS `sysctl` / `who` / `last` / `log show`，Windows PowerShell / `query user` / 安全日志 4625），权限不足时输出 `null` 并写明原因，报告写 `security-audit/report.json` |
| 看门狗 | `--watchdog` | 拉起自身（去掉 `--watchdog` 参数）；主进程退出码非 0 时写审计日志并 3 秒后重启，退出码 0 时看门狗退出；安装后由计划任务 / launchd 兜底拉起 |
| 安装向导 | `ransom-guard-setup`（Windows `ransom-guard-setup.exe` / macOS `Ransom Guard Installer.app`） | egui 图形化安装向导：选择安装位置、注册开机自启 / 后台守护（Windows 计划任务 SYSTEM + 失败重启；macOS LaunchDaemon `KeepAlive`），后台调用 `scripts/install-windows.ps1` / `scripts/install-macos.sh` 并实时显示进度与日志 |
| 远程面板 | `--mode panel --control URL [--token T]` | 只访问 Control HTTP/JSON 接口；`--check` 输出总览/Agent/告警/策略漂移/Hunt/命令/审计摘要；无 `--check` 启动 egui 集群视图（只读展示漂移、Hunt、命令与审计） |

## 3 进程与模块

单机（Standalone）模式为单进程程序：主线程 + UI，一个后台采集检测线程，一个文件监控线程（`core::watch::start`），`--watchdog` 为独立父进程；P8a/P8b 提供 Master / Control / Agent 独立可执行角色，共享库与协议见下表及第 9 节

| 模块 | 做什么 |
|---|---|
| `main` | 参数解析与模式分发（`standalone` / `panel`）、单实例锁（`create_new` 锁文件 + 存活探测，陈旧锁自动清理）、后台采集循环、启动文件监控与 ESF 事件流（`--esf-feed` / `--esf-response`）、按开关拉起原生 ESF helper 并检测 Windows minifilter 状态、启动异步威胁情报同步并按配置间隔后台自动刷新、`--sync-intel` / `--scan-memory` / `--canary-report` / `--intel-check` / `--patch-scan` / `--patch-install` 只读命令行模式、后台自动打补丁调度、`ui::run` |
| `lib.rs` | 共享库入口：导出 `core` / `model` / `config` / `constants` / `platform` / `protocol` / `ui` 与 `agent` / `master` / `controlapi` / `app`，供各 bin 复用 |
| `app/` | `args.rs`：`--flag value` 读取、布尔开关、参数/环境变量/默认值优先级 |
| `agent/` | Agent 出站守护：`mod.rs` 长连接、重连退避与 outbox 冲刷；`outbox.rs` SQLite 告警/本地审计哈希链/命令结果队列与确认清理；`policy_sync.rs` 策略哈希与 YAML 校验、原子落盘与版本记录；`hunt.rs` 本地限时检索与分块回传；`commands.rs` 命令 TTL/nonce 校验与本地护栏执行 |
| `master/` | `state.rs` 状态机：Agent 注册/心跳/离线判定、告警幂等入库、策略发布/回滚/漂移、Hunt 分发与结果聚合、命令审批/TTL/结果状态机、审计哈希链与事件广播；`agent_gateway.rs` 实现 `AgentGateway.Link` 双向流与 OutboxAck/策略/Hunt/命令下发；`control_service.rs` 实现内部 RPC；`pg.rs` 最小 PostgreSQL wire 客户端（trust/cleartext/md5/SCRAM-SHA-256）；`store.rs` 建表迁移、启动加载与写穿 |
| `controlapi/` | 无状态边缘：`http.rs` 路由与转发（含策略漂移/回滚、Hunt、命令审批、审计查询）；`proxy.rs` Master gRPC 客户端；`sse.rs` 将 WatchEvents 转为 SSE（agent/alert/policy/hunt/command/audit/overview）；`auth.rs` 可选 Bearer 鉴权占位；`errors.rs` RPC 错误到 HTTP 映射；不访问数据库、不持有状态 |
| `protocol/` | `proto/{common,agent,control}.proto` 平铺契约（common 含漂移/Hunt/命令/审计消息）；`tonic-build` + `pbjson-build` 生成 prost 类型与 JSON serde；`ensure_http_url` 地址规范化 |
| `bin/` | `ransom-guard-master`、`ransom-guard-control`、`ransom-guard-demo-cluster`、`ransom-guard-setup`（图形化安装向导）；Agent 与 Tunnel Edge 由主程序 `ransom-guard --mode agent / tunnel-edge` 提供 |
| `config/` | `paths.rs` 数据目录/配置/审计/锁路径；`load.rs` 加载配置；`sanitize.rs` 清洗校验；`save.rs` 清洗后原子写入 |
| `constants/` | `limits.rs` 容量与阈值；`severities.rs` 风险权重；`protected.rs` 受保护进程；`paths.rs` 文件名与默认监控目录；`network.rs` 默认黑名单与规则名前缀；`extensions.rs` 默认勒索后缀；`storage.rs` 审计轮转与导出前缀 |
| `model/` | 一实体/属性一文件：`proc` 等快照实体、`alert`（含 `attack` ATT&CK 标签）、`check`（`CheckItem` 自检项与 `SystemPosture` 基线快照）、`flow`（`FlowChain` / `FlowNode` / `FlowEdge` / `FlowKind` 事件关联链）、`code_sig`（`CodeSignature`：Identifier / TeamID / SigningID / CDHash / 证书链 / 平台与 ad-hoc 标记）、`decision`（TTL 封禁决策）、`settings`（含 `block_ttl_secs`、`auto_forensics`、`notify_*`）、`severity`、`risk`（`refresh_risk`）、`shared`（`Shared` 共享状态、告警去重、`raise_tagged` 与外发通知触发、自检与关联链缓存）；`ProcInfo` / `ConnInfo` / `ServiceInfo` / `EventInfo` / `Snapshot` / `Alert` / `Decision` / `Settings` / `Shared` |
| `core/audit/` | `log.rs` 审计日志追加、SHA-256 哈希链与 5MB 轮转、`verify_audit_at` / `verify_audit_log` 链校验；`export.rs` 告警 JSON 导出（含 `attack`） |
| `core/hunt.rs` | 本地威胁狩猎纯函数 `hunt(snapshot, alerts, query)`，输出进程/连接/服务/事件/告警/IOC 命中与命中字段，`HuntReport` 可序列化为 JSON |
| `core/collect/offline.rs` | 离线取证包写入 `write_offline_bundle`：快照 JSON、告警 JSON、摘要文本与带 SHA-256 的 `manifest.json` |
| `core/keyscan.rs` | 内存密钥提取与算法判定：按 aeskeyfind / CryKeX 思路用 AES-128/192/256 密钥扩展逐字节反推原始密钥（先做一轮扩展快速预判再整表校验）、识别 ChaCha20 / Salsa20 sigma 常量后的密钥候选、按 ASN.1 DER 与 PEM 结构定位 RSA 私钥、用 SM4 FK 常量判断国密实现；`scan_file` 流式分块（单文件上限 2 GiB）并解析 `pid_<n>_*.dmp` 归属进程，结果写入 `keys.json`，供响应记录页打码展示、复制与导出，进程行为页可对指定 PID 一键转储提取 |
| `core/forensics.rs` | 严重告警与「勒索 / 注入 / 凭据」类可疑高危行为在自动处置前自动取证：Windows 对涉事 PID 调用 `MiniDumpWriteDump` 采集完整内存 `.dmp`，macOS 采集 `sample` 调用栈；写入 `forensics/<时间戳>/` 并生成结构化 `case.json` 案件清单（告警 ID、目标进程、证据文件 SHA-256）；落盘后触发异步转储内存扫描、密钥提取与试解 |
| `core/cryptorecover.rs` | 密钥试解与多轮解密验证：对监控目录、蜜罐目录与最近命中文件中的高熵候选（勒索后缀 + 熵 ≥ 7.2 + 7 天内）逐一尝试 AES-128/192/256 的 ECB/CBC/CTR/CFB/OFB（含 BE/LE 计数器、头部 IV 布局）、ChaCha20（8/12 字节 nonce、计数器 0/1）、RC4（含 drop）与重复密钥 XOR；魔数命中后继续校验结构字段（ZIP 方法 / 文件名长度与可打印名、PDF 版本行 + 对象 + 字典、PNG IHDR 宽高、SQLite 页大小、OLE2 扇区位移、MP4 ftyp 品牌、TAR +257 标记）以拒绝「只解对首个分组」的假链；迭代加深逐层加宽，默认 3 层、深度到 7 层（1 把密钥可穷尽 7 层，2 把约 5 层，超预算显式标注未穷尽）；写 `recovery.json` 与 `recovered/<文件名>.head` 明文预览，支持一键整文件解密；`candidates_from_findings` 从 `keys.json` 结果提取可试解密钥，`recover_from_state` 供取证流程自动调用（快速一轮 + 深度回退，共享总预算）；`decrypt_batch` / `decrypt_batch_from_state` 复用已验证链多线程批量解密（按文件 round-robin 分片、线程数上限 8、单文件失败不中断、统计写 `batch.json`）；关机后（无内存）的载体扫描见 `core/offline.rs`，已知明文与快照方案见 [关机后恢复方案](architecture/offline-recovery.md) |
| `core/offline.rs` | 关机后离线内存载体扫描：探测 Windows `hiberfil.sys` / `pagefile.sys` / `swapfile.sys` / `MEMORY.DMP` / `Minidump\*.dmp` / `%LOCALAPPDATA%\CrashDumps\*.dmp` 与 macOS `/var/vm/sleepimage`、`/var/vm/swapfile*`；只读流式扫描（单文件 2 GiB、单次总量 4 GiB 上限、预算不足显式标记跳过），按（算法 + 密钥）去重，命中后写入 `offline/report.json`（路径 / 类型 / 体积 / 是否可读 / 实际扫描字节 / 未命中原因）并自动进入 `cryptorecover` 的验证式解密链路 |
| `core/keystream.rs` | 已知明文与 keystream 复用检测：由「历史明文 + 当前密文」推导 `keystream = 明文 XOR 密文`，自动尝试 0/16/12/8/24/32 字节头部偏移，对同目录候选（熵 ≥ 7.0、非明文）用 keystream 解出头部并做结构校验，命中即认定复用；自动识别重复密钥 XOR 周期并循环覆盖全长，整批解出到 `keystream/recovered`；`ecb_stat` / `scan_ecb` 统计 16 字节块重复率识别疑似 ECB，`scan_iv_reuse` 按首块分组定位 IV 未随机化；报告 `keystream/report.json`，命令行 `--keystream --plain <明文> --cipher <密文>` |
| `core/family.rs` | 勒索家族识别与解密器匹配：内置 9 个公开可核实的家族特征（后缀、勒索信文件名、正文片段），按证据加权打分并输出「公开解密器 / 执法密钥库 / 无公开解密器」结论与建议动作；`read_notes` 只读疑似勒索信小文本，`package_samples` 打包勒索信副本、每文件 512 KiB 头部、`manifest.json`（SHA-256）与 Crypto Sheriff 提交说明到 `families/samples-<时间戳>/`，报告写 `families/report.json` |
| `model/family.rs` | 家族识别结果模型：`FamilyCandidate`（家族、得分、证据、解密器、建议、参考链接）、`NoteEvidence`（勒索信文件名与命中片段）、`FamilyReport`（加密文件数、后缀分布、勒索信、候选、样本包与报告路径）与 JSON 归档 |
| `core/backup.rs` | 备份与快照可用性检查：macOS `tmutil listlocalsnapshots /` 解析本地快照时间戳，Windows `Get-CimInstance Win32_ShadowCopy` 解析 `DeviceObject` / `InstallDate`（兼容单对象与数组），检测 iCloud Drive / OneDrive / Dropbox / 坚果云 / Google Drive 目录并给出各服务版本历史入口；命令失败或无权限写入 `probe_note`，结论按「快照 → 云版本历史 → 外部备份」排序，报告写 `backups/report.json` |
| `model/backup.rs` | 备份检查结果模型：`SnapshotItem`（来源、类型、时间、设备或快照名）、`CloudHint`（服务、路径、版本历史提示）、`BackupReport`（平台、检查命令、失败原因、监控目录、快照、云目录、结论）与 JSON 归档 |
| `core/dllhijack.rs` | DLL 劫持 / proxy DLL 检测：手写最小 PE 解析（DOS 头 `e_lfanew`、`PE\0\0`、COFF、可选头 Magic 0x10B / 0x20B、数据目录第 0 项导出表、节表 RVA → 文件偏移），逐条读导出地址表并把落在导出目录范围内的条目判为转发、读出 `DLL.Func` 字符串；判定只出两类结论（同名系统 DLL 但不在 System32 / SysWOW64、导出 ≥4 且转发占比 ≥80% 的 proxy，全转发到系统 DLL 时升级为高危），解析失败时仅在同名系统 DLL 时给出命中；静态扫描默认目录（临时目录 / AppData / 下载 / 启动目录）与监控目录，`scan_in` 写 `dllhijack/report.json`，Windows 上对前 10 条命中用 `Get-AuthenticodeSignature` 补查签名（失败保持 `null`），实时入口 `on_dll_finding` / `on_dll_write` 仅在 Windows 由文件监控在 DLL 落盘时调用并带 T1574.001 标签告警（macOS 不加载 DLL，静态扫描仍可离线分析，避免无关告警） |
| `model/dllhijack.rs` | DLL 劫持检测结果模型：`DllFinding`（路径、文件名、目录、判定类型与中文展示名、级别、证据、导出数、转发数、转发目标、签名状态 `Option<bool>`、补充说明）与 `DllHijackReport`（扫描目录、解析数、跳过数、命中、报告路径、结论）及 JSON 归档 |
| `core/sysaudit.rs` | 系统安全审计：macOS 解析 `sysctl -n kern.boottime` 取开机秒数并换算本地时间与运行时长、`who` 取在线会话、`last -20` 解析登录 / 仍在线 / 重启 / 关机记录、`log show --last 24h` 按失败认证关键字计数；Windows 用 PowerShell 取 `LastBootUpTime` 转 RFC3339、`query user` 取在线会话、安全日志 4625 统计失败登录（被拒绝时记录「需要管理员权限」）；命令失败一律写 `probe_note`，报告写 `security-audit/report.json` |
| `model/sysaudit.rs` | 登录与开机审计结果模型：`AuditSession`（用户、终端、原始时间与时长描述、状态）与 `SysAuditReport`（平台、开机时刻与 Unix 秒、运行时长、在线用户、会话、失败登录 `Option<usize>`、统计窗口、权限说明、报告路径）及 JSON 归档 |
| `model/keystream.rs` | 已知明文结果模型：`ReuseHit`（复用文件、明文格式、置信度、依据、预览、已恢复字节）、`EcbStat` / `EcbHit`（块数、唯一块、重复块、占比）、`IvHit`（首块与复用文件列表）、`KnownPlainAnalysis`（keystream 长度 / 周期 / 偏移 / 命中 / 恢复数 / 报告路径）与 JSON 归档 |
| `model/recover.rs` | 试解结果模型：`CipherOp`（算法、模式、密钥、IV / nonce 来源、计数器、剥离长度、RC4 drop）可重放单层解密，`RecoveryLayer` 记录该层置信度与验证依据，`RecoveryResult` 汇总层链、明文格式、明文头十六进制与预览、证据说明与 JSON 归档 |
| `core/correlate.rs` | 事件关联流水线 `build_chains`：将告警按同 PID（7200 秒）、父子 / 同进程树（3600 秒）、同 IP（1800 秒）与无 PID 文件事件（60 秒）串联为 `FlowChain`（事件 A → B → C），节点保留 PID 与从告警详情提取的路径，供事件流向页、快捷处置与大屏拓扑展示 |
| `core/notify.rs` | 告警外发通知：在 `Shared::raise_tagged` 中对高危 / 严重告警异步推送钉钉自定义机器人与企业微信群机器人 Markdown webhook；`send_test` 供设置页一键发送测试消息；失败写处置记录 |
| `core/intel.rs` | 云端威胁情报：`IntelStore`（`intel.json` IOC 列表 + 信誉缓存，支持 `RANSOM_GUARD_INTEL_PATH` 覆盖路径）、`parse_feed` 解析 JSON / 纯文本 IOC、`sync_feed` 拉取 HTTP(S) / `file://` / 本地文件、`SourceStatus.children` 保存 ThreatFeeds.io 每个免费源的成功 / 失败与原因、`query_ip_online`（VirusTotal 优先，AbuseIPDB 兜底）与 `query_hash_online`、12 小时 TTL 缓存、`file_sha256_cached` 同步哈希、`file_sha256_cached_or_queue` 异步慢速预热队列（120ms/文件，用户 / 临时路径优先）、`enrich_async` 对可疑外联 IP 与危险进程哈希异步查询并告警；避免启动瞬间集中哈希拖慢系统 |
| `core/intel_scan.rs` | 本地中招排查：`analyze_local` 将活跃连接 IP、进程命令行、可执行文件 SHA-256、告警记录与蜜罐命中与情报 IOC 比对，生成 `LocalIntelReport`（扫描计数、线索、说明）；`start_local_scan` 在后台线程更新 `Shared.intel_scan` 并写审计日志 |
| `core/patch.rs` | 系统补丁与自动打补丁：`start_scan` / `start_install` 后台调用 `platform::scan_patches` / `platform::install_patches` 并更新 `Shared.patch_status`；`auto_patch_due` 按开关、演示模式、运行中状态、基线可用性与周期冷却（1–168 小时）判定；`maybe_auto_patch` 由采集主循环调用，失败生成中危告警并写审计日志 |
| `core/memscan.rs` | 进程内存与取证转储扫描：`patterns_from_settings` 生成黑名单/情报 IP 与勒索标记特征；`scan_bytes` / `scan_file` 支持 ASCII 与 UTF-16LE 双编码、流式分块（单文件上限 512 MiB）；Windows `OpenProcess` + `VirtualQueryEx` + `ReadProcessMemory`，macOS `task_for_pid` + `mach_vm_region` + `mach_vm_read_overwrite`（自身进程可直接扫描）；`auto_scan_danger_pids`、`scan_forensics_dir`、`scan_danger_now` 告警接入 |
| `core/util/` | `text.rs` 按字符截断；`time.rs` 完整时间与时分秒格式化；`file.rs` SHA-256 流式摘要、Shannon 熵计算与文件熵采样 |
| `core/collect/` | `service.rs` 调度：演示模式返回模拟快照、真实模式转平台采集，并每 5 分钟缓存 `SystemPosture` 安全基线（失败记录 `posture_error`）；`demo.rs` 按域拆演示数据；`snapshot.rs` 组装快照与 warnings |
| `core/watch/` | `manager.rs` 监控线程与告警触发（场景引擎 + 诱饵校验 + 熵采样）；`filters.rs` 自身目录过滤、元数据事件忽略、重命名/删除事件判定、后缀匹配与 10 分钟去重桶；`canary.rs` 目录 token 随机化诱饵创建、SHA-256 指纹校验与篡改判定；`burst.rs` 10 秒突发滑动窗口；`persistence.rs` launchd plist 路径判定 |
| `core/esf.rs` | 外部 ESF JSONL 事件流消费：`parse_line` 解析 `exec`（含可选事件签名）/ `mmap` / `rename` / `unlink` / `write` 与 `auth_*`（含 `auth_exec`，支持 `NOTIFY_` / `es_event_type_` / `auth_` 前缀与只读 open 忽略）；`handle_event_decide` 对 `exec` 复用代码签名策略与命令行规则，对 `mmap` 做签名/可疑目录检测，对文件事件执行诱饵校验、勒索后缀与熵采样，对 AUTH 事件调用文件驱动拦截或 `decide_exec_with_policy` 执行拦截并产生告警；`start_feed_with_response` 后台消费文件 / FIFO / stdin 并写回 `{"id","action","reason"}` 响应 |
| `core/esf_native.rs` | 原生 ESF helper 托管：`policy_json` / `write_policy` 生成保险箱目录、写入白名单、诱饵前缀与勒索后缀策略到 `esf_policy.json`；`helper_path` 按环境变量 / 可执行文件同级 / `Contents/Resources` 定位 `RansomGuardESF`；`start` 以 `--policy` 与 `--parent-pid` 拉起 helper，逐行解析 NDJSON（`esf_status` / `esf_block` / `esf_stats` / `esf_error`），拦截事件抬「保险箱」严重告警（T1486）并标记危险进程；`diagnose` 为 `--esf-native` 前台探活与事件流诊断；`entitlement_state` 读取 helper 的 ES entitlement |
| `core/remediate.rs` | 中毒后应急处置：`plan` 汇总危险进程、可隔离可执行文件、可疑持久化项与待回滚副本；`execute` 按序结束进程、隔离文件（`quarantine_file` 记录 SHA-256 与原始路径）、调用平台停用持久化项并 `vault::restore_all` 回滚；`list_quarantine` / `restore_quarantine` / `delete_quarantine` 管理隔离区；演示模式、防护暂停与只读模式拒绝执行 |
| `core/detect/` | `engine.rs` 快照检测编排与告警/动作辅助（`raise_tagged` / `push_alert_with_attack`）；`registry.rs` 外置 `rules/` 目录加载与状态诊断（跳过 `posture/` 与 `signature/`）；`schema.rs` YAML 结构与字段校验（`attack` / `tags` 规范化）；`posture_policy.rs` Wazuh SCA 风格安全自检策略加载（`rules/posture/*.yaml`，内嵌默认策略兜底，校验 condition/platform/version）；`posture.rs` 按策略评估主机基线并生成带 ATT&CK 标签的自检项；`signature_policy.rs` Santa 风格代码签名策略加载（`rules/signature/*.yaml`，优先级与通配符判定，支持 `binary` / `certificate` / `team_id` / `signing_id` / `cdhash` / `identifier`，内嵌默认放行策略兜底）；`rules_signature.rs` 可执行文件签名策略检测（`check_path` / `check_path_with_sig` 供快照与 ESF exec/mmap/auth_exec 复用）；`scenario.rs` CrowdSec 风格 leaky bucket 场景引擎（容量、泄漏、distinct、blackhole、分组）；`rules_process.rs` 进程路径与异常执行链；`rules_command.rs` 命令行特征匹配与组合条件；`rules_persistence.rs` 7045 事件与服务/launchd 路径；`rules_network.rs` C2 黑名单与 443 外联 |
| `core/respond/` | `guard.rs` 处置前置校验：`ensure_killable`、`validate_ip`、`firewall_rule_name`；`policy.rs` 候选动作与 `should_auto_respond`（仅严重告警）；`bouncer.rs` Decision 持久化、封禁续期、到期自动解除、手动撤销；`executor.rs` 自动处置执行、回写告警与审计；`file_guard.rs` ESF AUTH 文件操作拦截决策（诱饵与勒索后缀写入/改名/删除拒绝，其余放行） |
| `platform/` | `mod.rs` 统一分发（`block_ip` / `unblock_ip` / `inspect_code_signature` / `binary_sha256` / `leaf_cert_sha256` / `signature_supported` / `esf_status` / `collect_posture`）；`win/{collect,process,response,persist,posture}.rs` 实现 PowerShell 采集、Win32 身份校验、taskkill/netsh 封禁与解封规则删除、主机基线与 IOC 残留采集；`mac/{collect,proc,net,plist,fs,response,posture}.rs` 实现采集编排、ps 解析/libproc、lsof 连接、plist 扫描、持久化目录、kill/route 封禁解封与 SIP / FileVault / Gatekeeper / 防火墙基线采集；`mac/signature.rs` 调 `/usr/bin/codesign` 解析并缓存签名、二进制 SHA-256 与叶子证书 SHA-256（`--extract-certificates` 导出 `cert0`）；`mac/esf.rs` 检测 ESF entitlement 状态；`esf/` 为原生 helper 源码（Swift + Entitlement，`scripts/build-esf-macos.sh` 构建）；`drivers/windows/RansomGuardMinifilter` 为 Windows minifilter 驱动骨架（WDK 工程 + 注册表策略 + 通信端口）；`other.rs` 降级 |
| `ui` | `ui.rs`：egui 深色石板风界面（低饱和蓝黑底 + 细描边 + 状态色）：侧栏分组导航（监控中心 / 终端 / 系统）与顶栏状态 chip，页面含总览 / 实时大屏 / 事件流向 / 告警中心 / 安全自检 / 蜜罐诱饵 / 威胁情报 / 活动监视 / 网络连接 / 响应记录 / 防护设置；实时大屏隐藏侧栏自动全屏，展示事件吞吐、防护管线、综合风险仪表、关联流水线拓扑（贝塞尔连线 + 流动光点）、风险与扰动热力格与实时事件，`Esc` 退出；存在未处理严重告警且防护开启时进入全屏红色预警锁定（警示射线 / 扫描线 / 警条 / 巨型暴走小守卫，确认后记住已处理告警 ID 不再重复弹窗）；小守卫宠物按风险/告警切换心情，大屏顶栏点击触发 5 秒暴走彩蛋；顶栏 chip 与总览/自检卡片支持点击跳转，进程 / 网络 / 运行信息路径支持双击复制，设置页列表（黑名单 / 监控目录 / 后缀）支持标签自动换行、单条添加与弹窗批量编辑；告警展示 ATT&CK 标签，事件流向链路与告警支持展开详情 / 定位进程 / 结束进程 / 取消共享 / 打开位置快捷处置（链路卡片统一内边距、展开详情节点缩进分框；定位进程自动清空筛选、滚动选中并在活动监视整行高亮，超出 300 行的目标临时置顶）；活动监视页保留原有顶部概览卡片与进程表布局，底部新增活动趋势图表卡片，以火花线展示 CPU 负载 / 内存占用 / 磁盘读写 / 网络收发实时走势并附带合计与最高进程摘要；情报源卡片按标题行 + 摘要行展示，失败子源独立红框卡片，成功子源以自适应换行 chip 展示各自 IOC 数，IOC 浏览支持搜索 / 类型筛选与分页磁贴（每页 60 条，首页 / 上一页 / 下一页 / 末页，点击复制）；响应记录展示生效封禁决策与剩余 TTL 并支持解除；`remote.rs`：集群控制台只读总览 / Agent / 告警 / 策略漂移 / Hunt / 处置命令 / 审计（仅访问 Control） |

## 4 采集与检测

### 4.1 采集源

| 平台 | 采集 | 实现 |
|---|---|---|
| Windows | 进程（PID、父 PID、名称、路径、命令行）、Established TCP 连接、服务（名称、显示名、状态、启动模式、路径）、System 日志 7045 最近 25 条 | 绝对路径 `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass`，`CREATE_NO_WINDOW`，输出强制 UTF-8；非 0 退出或空输出返回错误，由主线程展示采集异常 |
| macOS | 进程（`pid=,ppid=,command=`）、Established TCP 连接（`lsof -nP -iTCP -sTCP:ESTABLISHED -Fpcn`）、launchd 持久化项（`/Library/LaunchAgents`、`/Library/LaunchDaemons`、`~/Library/LaunchAgents` 的 plist） | `/bin/ps`、`/usr/sbin/lsof` 绝对路径；lsof 失败且 stderr 非空时记入 `Snapshot.warnings` 并保留进程/持久化结果，进程采集失败则整轮报错 |
| 其它平台 | 无真实采集 | `platform/other.rs` 返回“不支持”，仅演示模式可用 |

### 4.2 检测规则

命令行特征规则外置在 `rules/windows/command.yaml`（41 条）与 `rules/macos/command.yaml`（13 条），运行时由 `core/detect/registry.rs` 按可执行文件目录 / `RANSOM_GUARD_RULES_DIR` 等位置查找并解析，不内嵌进二进制；规则支持 `attack` 与 Sigma 风格 `tags`（`attack.t1490`）标注 ATT&CK 技术，命中后写入 `Alert.attack` 并随告警展示、导出与集群上报；单个文件解析失败会跳过并输出警告，无内置命令规则兜底；其余进程 / 7045 / 服务 / 网络规则在 `core/detect/rules_{process,persistence,network}.rs`；去重在 `Shared::raise` / `raise_tagged`（同一 dedup key 只告警一次，集合超过 20000 清空）规则格式见 [规则文件格式](integration/rules.md)

| 维度 | 规则 |
|---|---|
| 进程 | 伪装 Chrome 组件的可疑进程（`chrome-helper.exe` 或 `chrome-*` 位于 Temp）；Windows `\windows\temp\`、`\appdata\local\temp\`、`\programdata\syshealth` 可执行；macOS `/tmp/`、`/private/tmp/`、`/var/tmp/`、`/users/shared/` 与 `/library/caches/`（排除 `.app/contents/macos/` 更新器）可执行；`msbuild.exe` 父链含 `w3wp.exe` 或命令行/路径含 Temp、ProgramData、SysHealth |
| 命令行 | 外置 YAML 规则覆盖删卷影/备份/清日志/擦盘、PowerShell 编码/隐藏窗口/下载执行/动态表达式、certutil 下载与解码、bitsadmin/mshta/regsvr32/rundll32、停数据库服务、停机修复、删 USN、WMI 创建进程、Defender 排除项/关闭实时或行为监控/禁用启动、关闭 Windows 防火墙、停止/删除 Windefend、清除审计策略、停止卷影服务；macOS `tmutil deletelocalsnapshots/disable`、`diskutil apfs deletevolume/erasevolume`、`csrutil disable/authenticated-root disable`、`spctl --master-disable/--global-disable`、`xattr -d com.apple.quarantine`、`pfctl -d`、`socketfilterfw --setglobalstate off`、`launchctl disable system`、`do shell script`；每条规则可带 ATT&CK 标签 |
| 组合条件 | SysHealth + `schtasks`/`programdata`/`msbuild`；`sc create`；`reg add` 写 `CurrentVersion\Run`；`net user … /add`；`iisreset /stop`；`curl/wget` 加 `sh ./` / `| sh` / `/tmp/`；可疑目录 `schtasks /create`；可疑目录 `launchctl load/bootstrap` |
| 持久化 | 7045 事件最近 48 小时内消息含 `\temp\` / `\appdata\` / `syshealth` / `chrome-helper`；服务路径命中 Windows Temp/AppData/SysHealth 或 macOS `/tmp` `/private/tmp` `/library/caches` `/users/shared`（排除已知资产采集驱动 `assetmon_*`）；launchd plist 新增/修改 |
| 代码签名（macOS） | `rules/signature/*.yaml` 定义 `default_action`（`allow` / `deny`）与规则（`type`: `binary` / `certificate` / `team_id` / `signing_id` / `cdhash` / `identifier`，支持 `*` / `?` 通配）；优先级 `binary` > `certificate` > `team_id` > `signing_id` > `cdhash` > `identifier`，同优先级 `deny` 胜出；未命中采用 `default_action`（`deny` 即白名单模式，未签名二进制也会命中）；签名由 `/usr/bin/codesign -dv --verbose=4` 解析并按路径 + mtime + 大小缓存，二进制 SHA-256 仅在存在 `binary` 规则时计算，叶子证书 SHA-256 仅在存在 `certificate` 规则时通过 `codesign -d --extract-certificates` 导出计算；命中 `deny` 产生「签名校验」告警并携带 ATT&CK 标签（默认 `T1553.002`） |
| 安全自检 | 5 分钟缓存采集：OS 版本/最近补丁/90 天补丁数、SMBv1、RDP、WinRM、防火墙、Defender、IIS、监听端口、事件 IOC 残留；检查项由 `rules/posture/*.yaml` 定义（`id/condition/platform/category/severity/title/advice/attack/enabled`，外置缺失时回退内嵌默认策略），按平台过滤并生成补丁滞后（存在可被远程利用的高危漏洞风险）、OS 过旧、暴露面、远控工具风险，严重/高危同步告警并携带 ATT&CK 标签；macOS 检查 SIP / FileVault / Gatekeeper / 防火墙 |
| 网络 | 远端地址命中黑名单 IP（配置清洗后统一规范化）或威胁情报 IOC / 在线信誉缓存判定恶意 IP（`intel_enabled`）；非黑名单但端口 443 且进程路径含 `\temp\` / `\appdata\` / `syshealth`（当前按 Windows 路径匹配）；检测循环异步对未知外联 IP 与危险进程哈希做在线信誉查询，命中恶意产生严重告警 |

### 4.3 综合风险分

未确认告警按级别加权求和：严重 45 / 高危 25 / 中危 10 / 提示 0，封顶 100；`refresh_risk` 每次检测或文件告警后写入 `history`（最多 120 点）；确认/取消确认后重算

## 5 文件监控与诱饵

- 监控目录取 `settings.watch_dirs`（Windows 默认所有本地固定磁盘，盘根拆分为顶层目录并跳过 Windows / 回收站 / 恢复分区等系统目录；macOS 默认 `~/Documents`、`~/Desktop`、`~/Downloads`）；macOS 额外监听 `platform::persistence_watch_dirs()` 返回的 LaunchAgents / LaunchDaemons（非递归）
- 启动时按目录 token（目录路径 SHA-256 前 8 位）在各监控目录创建 336 个诱饵（默认 Documents / Desktop / Downloads 三目录约 1000+ 个）：通用 36 个（根部 12 个 `.ransomguard_canary_<token>_01..12.{docx,xlsx,pdf,txt,csv,sql,bak,jpg,pptx,png,zip,key}` + 3 个隐藏子目录 `.ransomguard_canary_box/`、`.ransomguard_canary_vault/`、`.ransomguard_canary_backup/` 各 8 个 `{zip,pdf,sql,jpg,docx,xlsx,bak,key}`），以及 `.ransomguard_canary_box/` 内的 300 个中间件 / ERP 主题诱饵：数据库 60（MySQL / PostgreSQL / Oracle / SQL Server / MongoDB 配置与转储）、Redis 40（dump.rdb / appendonly.aof / redis.conf / nodes.conf / users.acl）、Kafka 40（server.properties / JAAS / 分区日志 / ZooKeeper）、ClickHouse 40（config.xml / users.xml / 备份 SQL / system 表导出）、常用中间件 30（Elasticsearch / ZooKeeper / RabbitMQ / Nacos / etcd / MinIO / RocketMQ / Nginx）、金蝶 45（EAS / K3 / 云星空账套备份、凭证、许可）、用友 45（U8 / NC / YonBIP 账套备份、凭证、许可）；主题诱饵使用真实业务文件名与按分类生成的伪配置文件头，内容仍由目录 token 与相对路径确定性生成并携带唯一 token 标记，按扩展名生成 256B–8KB 不同大小；`is_canary_path` 同时识别前缀诱饵与隐藏蜜罐盒内任意深度主题诱饵；`Shared.canary_count` 与 `Shared.canaries` 记录数量、分类及每个诱饵状态
- 界面查看：侧栏「监控中心 → 蜜罐诱饵」页面展示诱饵总数 / 已布防 / 异常 / 单目录布防统计，支持按「全部 / 通用 / 数据库 / Redis / Kafka / ClickHouse / 中间件 / 金蝶 / 用友」分类筛选与每页 120 个分页，按监控目录分组以卡片列出诱饵（文件名、分类、大小、状态、最近攻击进程）；上方「蜜罐访问与攻击溯源」卡片展示活跃攻击进程 / 命中诱饵 / 累计访问与分类命中统计、攻击者画像（按进程名 + PID 聚合，含命中次数、涉及分类、最近目标 / 操作 / 时间与命令行摘要）与访问时间线（时间、操作、进程、ATT&CK 阶段标签、诱饵分类与名称）；时间线随搜索与分类筛选联动；支持导出溯源报告 JSON、搜索文件名 / 目录 / 分类 / 进程、仅看异常、双击复制完整路径与「重新部署诱饵」（覆盖恢复全部诱饵内容并回到已布防）
- 攻击溯源报告：`build_canary_trace` 聚合生成 `CanaryTraceReport`（生成时间、诱饵总数 / 已布防 / 异常 / 命中诱饵数、累计命中次数、按命中次数排序的攻击者画像、分类统计、按最近时间倒序的命中记录）；`attack_phase()` 按状态 / 操作与诱饵主题映射攻击阶段与 ATT&CK 技术（篡改 / 删除 / 拦截或写入改名操作 → 数据破坏 / 勒索 T1486；中间件 / 数据库 / ERP 主题诱饵的读取访问 → 凭据 / 数据收集 T1552；通用诱饵访问 → 诱饵访问 / 探测 T1005）；界面「导出溯源报告」写入数据目录 `canary-trace-<时间戳>.json` 并写审计日志，`--canary-report [--json] [--top N]` 可在无界面环境输出摘要或完整 JSON
- 进程归因：ESF 事件流与 AUTH 拦截携带 PID，通过 `platform::process_identity` 解析进程名与可执行路径并关联快照中的命令行，精确记录访问 / 写入 / 改名 / 删除 / 已拦截操作；普通文件系统事件无 PID 时按命令行引用匹配或唯一已知危险进程尽力归因，并在详情中标注需接入 `--esf-feed` 以精确归因；大屏「蜜罐诱饵」节点与防护管线「蜜罐诱饵」行、安全自检行支持点击跳转到对应菜单
- 事件过滤：忽略 `Access` 与 `Modify(Metadata)`；路径以本程序数据目录开头的忽略，避免自身写审计/配置触发误报
- 行为场景（CrowdSec leaky bucket）：`file-burst` 全局 10 秒容量 = `burst_threshold`、blackhole 60 秒；`dir-rename-burst` 与 `dir-delete-burst` 按父目录分组、容量 = `max(threshold/2, 5)`、blackhole 300 秒；同一窗口内同一路径仅计一次，溢出产生严重告警并附 ATT&CK 标签（T1486 / T1485）
- 告警：诱饵路径事件触发时校验 SHA-256 指纹（被改写或删除/改名即判定篡改）并附带文件熵值；后缀命中 `watch_exts` 为严重并附熵值（≥ 7.2 标注疑似已加密）；launchd plist 变更为高危（T1543.001）
- 去重：蜜罐/后缀/plist 使用 10 分钟时间桶；场景告警按场景 blackhole 时长分桶；命中后刷新风险分
- ESF 事件流（`--esf-feed`）：`exec` 事件复用签名策略与命令行规则（去重键 `esf:sig:<pid>:<rule>:<path>` / `esf:cmd:<pid>:<title>:<path>`）；`rename` / `write` / `unlink` 事件对蜜罐路径校验哈希与熵值、对勒索后缀采样熵值并附事件类型与 PID，只读 open 事件忽略；处理完成后刷新风险分
- ESF AUTH 文件驱动拦截（`--esf-feed` + `--esf-response`）：`auth_open` / `auth_write` / `auth_create` / `auth_rename` / `auth_unlink`（或 `event:"auth"` + `action`）带 `id` 字段；`core/respond/file_guard.rs` 在防护启用且 `file_guard_enabled=true` 时，对诱饵蜜罐路径与勒索后缀的写入 / 改名 / 删除返回 `deny`（删除勒索后缀文件放行），只读操作与普通文件返回 `allow`；`auth_exec`（或 `auth` + `action:"exec"`）在 `exec_guard_enabled=true` 时按代码签名策略判定，拒绝则返回 `deny` 并产生严重告警「ESF AUTH_EXEC 已阻止未授权程序执行」；拒绝时均标记危险进程；响应 JSONL 写回 stdout 或 `--esf-response` 指定文件，由外部已授权 ESF 客户端在内核态强制执行；Windows 预留同一决策接口与响应协议
- 原生 ESF 内核拦截（macOS）：`esf_native_enabled` 开启后把保险箱 / 白名单 / 诱饵前缀 / 勒索后缀写入数据目录 `esf_policy.json`，拉起 `RansomGuardESF`（`--policy`、`--parent-pid` 防孤儿）；helper 订阅 `AUTH_OPEN`（FWRITE）/ `AUTH_CREATE` / `AUTH_TRUNCATE` / `AUTH_RENAME` / `AUTH_UNLINK`，命中即返回 deny（open 事件将 flags 归零），以 NDJSON 回传 `esf_status` / `esf_block` / `esf_stats` / `esf_error`；拦截事件产生「保险箱」严重告警（T1486）、同步蜜罐「攻击已拦截」并标记危险进程；helper 缺失、无 entitlement 或非 root 时输出可读错误，界面展示 helper 路径、entitlement 与运行状态
- 告警降噪：场景突发需加密后缀 / 高熵 / 诱饵 / 危险进程佐证才升级为严重，否则降为 Medium；低熵 `.enc`、备份同步 / 压缩 / 构建 / 加密工具触碰诱饵、安装器 Temp 运行与服务 / 启动项创建、7045 服务安装、非可疑 launchd 变更均降级；首次采集只建立基线，不对既有临时进程 / 服务 / 外联做启发式告警；浏览器 / 系统更新 / 云同步外联跳过情报 IP 误报；Finder / Explorer 与终端 / IDE 启动的临时构建产物降级；`xattr`、`do shell script`、编码 PowerShell、`curl | sh` 与安装器计划任务降级；保险箱未归因写入不再挂起；同类通知 120 秒节流；ESF helper 缺失或未签名只做状态提示；平台系统进程与构建工具的活动指标不再作为安全告警，Go 构建缓存与 IDE / 终端启动的临时构建产物跳过临时目录告警，Shell 下载执行规则改为真实管道 / 落盘执行链路，告警去重改为进程路径 + 10 分钟时间桶；规则 YAML 支持独立 `exceptions`（进程 / 路径 / 命令行 / 原因 / 负责人 / 过期时间），周期检测与 ESF exec 共用；新增 Office / PDF / 浏览器异常启动 Shell 或下载器的进程血缘规则；私网、回环、链路本地、组播与 IPv6 ULA / link-local 地址不参与威胁情报命中
- Windows 体验：默认全盘监控所有本地固定磁盘，盘根拆分为顶层数据目录并跳过系统 / 缓存 / 构建目录；设置页「全盘监控」可一键重新填入；服务 / 7045 事件 / GPU 采样 15 秒缓存，主采集循环保持 2 秒；`NtSuspendProcess` / `NtResumeProcess` 支持真实挂起与恢复，界面按执行记录展示挂起状态；保险箱与监控路径统一 `/` 与大小写
- 勒索现场：严重告警未携带 PID 时，自动从告警文本、最近文件命中与危险进程列表归因，展示 PID、进程名、镜像路径与归因来源；现场可直接进入应急处置，二次确认后结束危险进程、隔离文件、停用自启动并回滚保险箱，也可挂起 / 恢复 / 结束进程、封禁 C2 或解除现场
- 应急处置：检测到危险进程后，「响应记录」页生成处置计划（危险进程 / 可隔离文件 / 可疑自启动 / 待回滚副本），支持预演后一键执行；隔离区保留 SHA-256、原始路径与是否移除原文件，可恢复或永久删除；关键系统进程与系统目录自动跳过，演示模式、防护暂停与只读模式直接拒绝
- Windows minifilter 骨架：`IRP_MJ_CREATE` 预操作按写 / 删除访问与 `IRP_MJ_SET_INFORMATION` 的改名 / 删除 / 截断检查 DOS 路径，从服务 `Parameters` 读取 `Enabled` / `VaultDirs` / `AllowedProcesses` / `CanaryPrefixes` / `RansomExts`，命中返回 `STATUS_ACCESS_DENIED` 并通过通信端口上报；用户态 `install-minifilter.ps1` 从 `config.json` 下发策略、创建文件系统驱动服务并 `fltmc load`；驱动需 WDK 构建与 Microsoft 驱动签名，未加载时由轮询监控兜底
- ESF `exec` / `mmap` 增强：`exec` 事件可携带外部客户端提供的 `team_id` / `signing_id` / `cdhash` / `identifier` 等签名字段，直接用于签名策略判定（免去 `codesign` 调用）；`mmap` 事件仅保留可执行映射，命中签名策略拒绝或来自 `/tmp` `/private/tmp` `/var/tmp` `/Users/Shared` `/Library/Caches` 时产生告警；签名策略新增 `certificate`（叶子证书 DER SHA-256）规则类型，优先级 `binary` > `certificate` > `team_id` > `signing_id` > `cdhash` > `identifier`
- 内存扫描：`patterns_from_settings` 汇总黑名单 IP、情报 IOC IP、恶意信誉缓存 IP 与勒索标记字符串；`auto_scan_danger_pids` 在每轮检测后对危险进程异步扫描（同一 PID 120 秒冷却，每轮最多 3 个）；`forensics` 自动取证后异步扫描新目录；命中产生「进程内存命中威胁情报/勒索特征」严重告警（去重键 `memscan:<target>:<pattern>:<10分钟桶>`）；`--scan-memory` 提供只读命令行扫描
- 告警关联：`core/correlate.rs::build_chains` 将告警按同 PID（7200 秒）、父子 / 同进程树（3600 秒）、同源 IP（1800 秒）与无 PID 文件事件（60 秒）串联为 `FlowChain`，在「事件流向」页与大屏拓扑中以节点卡片 + 贝塞尔箭头 + 流动光点展示
- 活动监视采集与联动：`model/activity.rs::ProcActivity` 扩展用户、累计 CPU 时间、空闲唤醒、虚拟内存、磁盘累计读写、网络累计字节 / 包数与包速率；macOS 通过 `proc_pid_rusage`（RUSAGE_INFO_V6 / V4 回退）+ `proc_pidinfo(PROC_PIDTASKINFO)` 采集原生指标，`nettop -P -L 1 -x -J bytes_in,bytes_out,packets_in,packets_out` 按表头名解析网络字节与包计数并以相邻采样差值计算速率，`ps -axo pid=,user=` 映射 PID → 用户；Windows 通过 `Win32_PerfFormattedData_PerfProc_Process` + `Win32_Process`（含虚拟内存、累计 CPU 时间与磁盘传输字节）采集；`core/detect/rules_activity.rs` 以连续 2 个采样周期命中阈值联动生成「活动」类告警并标记风险进程；界面沿用活动监视表并在页面底部新增「活动趋势 · 近 2 分钟」图表卡片（CPU 负载 / 内存占用 / 磁盘读写 / 网络收发实时火花线与合计 / 最高进程 / 累计读写 / 收发包速率摘要），趋势历史保存在 `ProcHistory`（每轮采集一个点，最多 60 点，宽屏 4 列、窄屏 2 列自适应）
- 链路快捷处置：`FlowChain::primary_pid()` / `primary_path()` 从节点提取主进程 PID 与路径，每条链路卡片提供「展开详情」（展示全部节点标题、时间、PID 与路径）、「定位进程」（跳转活动监视并选中 PID）、「结束进程」（二次确认后校验镜像并结束）、「取消共享」（macOS 通过 `/usr/sbin/sharing -l` 匹配并 `-r` 移除关联共享点，无匹配时停止 SMB 文件共享服务；Windows 移除匹配路径的 SMB 共享；均需管理员 / root 权限）、「打开位置」（macOS Finder `open -R` / Windows 资源管理器 `/select`）；告警中心亦提供「定位进程」与共享目录告警的「取消共享」快捷按钮
- 自动取证：严重告警与勒索 / 注入 / 凭据类可疑高危行为在自动处置前调用 `core/forensics.rs::capture_on_critical`，Windows 使用 `MiniDumpWriteDump`、macOS 使用 `sample`，输出到数据目录 `forensics/<时间戳>/`（转储文件 + `case.json` 案件清单）；随后 `keyscan` 自动提取 AES / ChaCha / RSA / SM4 密钥材料写入 `keys.json`，再由 `cryptorecover` 对候选密文做真实解密验证（命中明文魔数或合法文本才计入），结果写 `recovery.json` 并可在响应记录页查看链路、打开明文预览与整文件解密；可在设置页关闭，`--check` / `--collect` / `--hunt` 等只读模式不执行
- 外发通知：高危 / 严重告警在 `Shared::raise_tagged` 中经 `core/notify.rs::maybe_notify` 异步发送钉钉 / 企业微信 Markdown 机器人 Webhook；设置页支持消息模板本地预览与发送测试消息

## 6 处置与安全护栏

| 项 | 规则 |
|---|---|
| 自动处置范围 | 仅严重告警（`Severity::Critical`）；`auto_kill` / `auto_block_ip` 开关独立控制；演示模式或暂停防护（`shield_enabled=false`）直接跳过 |
| 结束进程 | Windows `System32\taskkill.exe /F /T /PID`（隐藏窗口）；macOS `libproc::proc_pidpath` 校验镜像后用 `libc::kill(pid, SIGKILL)`；两端都先过 `response::ensure_killable`，再校验当前进程镜像路径与检测时刻一致（防 PID 复用） |
| 封禁 IP | 先过 `response::validate_ip`；Windows `System32\netsh.exe advfirewall` 添加 `RansomGuard-Block-<清洗后的IP>` 出站阻止规则；macOS `/sbin/route -n add [-inet6] -host <ip> 127.0.0.1/::1 -blackhole`（需 root，已存在视为成功）；成功后生成带 `block_ttl_secs` 的 `Decision` 并持久化，同一 IP 重复封禁续期 |
| 到期与解封 | 采集线程每轮调用 `bouncer::purge_expired`，到期决策调用平台 `unblock_ip`（Windows 按规则名删除 netsh 规则，macOS `route delete -host`，规则不存在视为成功）并写入审计；启动时从 `decisions.json` 恢复决策 |
| 失败处理 | 处置失败或校验跳过写入告警的 `auto_action` 与处置记录；对象已退出、权限不足、镜像变化分别给出原因 |
| 手动处置 | UI 的「结束 PID」「封禁 IP」复用同一套平台接口与校验；响应记录页展示生效决策并可二次确认解除封禁；演示模式跳过并记录 |
| 其它护栏 | 单实例锁；`--check` 只读；告警去重集合上限 20000；配置与导出文件原子写入；watchdog 异常退出重启 |

## 7 配置、数据与审计

| 数据 | 路径 | 说明 |
|---|---|---|
| 配置目录 | Windows `C:\ProgramData\RansomGuard`；macOS `~/Library/Application Support/RansomGuard`；其它 `ransom-guard-data` | 首次读取缺失按默认值 |
| 配置文件 | `config.json` | `shield_enabled`、`auto_kill`、`auto_block_ip`、`auto_forensics`、`demo`、`blacklist`、`watch_dirs`、`watch_exts`、`burst_threshold`、`block_ttl_secs`、`notify_enabled`、`dingtalk_webhook`、`wecom_webhook`、`notify_intel_sync`、`self_protect`（默认启用，安装路径下对程序包 / 安装目录与自启配置施加不可变保护，关闭与卸载需授权码）、`license_code`（离线 Ed25519 签名授权码，绑定本机机器码与有效期）、`theme`（界面主题：slate / aurora / violet / ember / abyss / light，默认 slate；abyss 为深渊红恐怖氛围主题）、`sqlite_enabled`（SQLite 事件存储开关，默认开启）、`event_retention_days`（事件保留天数，默认 30，限幅 1–365）、`intel_enabled`、`abusech_auth_key`、`intel_source_malwarebazaar`、`intel_source_threatfox`、`intel_source_urlhaus`、`intel_source_tweetfeed`、`intel_source_threatfeeds`、`intel_refresh_hours`、`intel_feed_url`、`virustotal_api_key`、`abuseipdb_api_key`、`memscan_enabled`、`file_guard_enabled`、`exec_guard_enabled`、`vault_enabled`（保险箱开关，需 vault 插件授权）、`vault_dirs`（受保护业务目录，绝对路径 ≤30）、`vault_allowed_processes`（允许写入的进程名白名单）、`vault_services`（托管业务：名称 / 命令 / 参数 / 工作目录 / 自动启动）、`launch_ui_at_login`、`update_pre_hook`、`update_post_hook`、`update_auto_install`、`update_auto_relaunch`、`update_notify`；加载时清洗：黑名单仅保留合法 IP、目录仅绝对路径（≤50）、后缀规范化且仅字母数字下划线（≤200）、阈值限幅 5–1000、封禁 TTL 限幅 60–86400、abuse.ch Auth-Key 仅允许字母数字与 `-`/`_`、刷新间隔限幅 1–72、情报订阅源仅接受 http(s) / `file://` / 绝对路径；非法项数量写入处置记录 |
| 封禁决策 | `decisions.json` | 生效与历史 `Decision` 列表（目标 IP、原因、关联告警、创建/到期时间、是否生效），最多保留 200 条；封禁、续期、解除与到期均原子写入 |
| 事件数据库 | `events.db`（可用 `RANSOM_GUARD_EVENTS_DB` 覆盖） | SQLite WAL 事件存储：`alerts` 保存告警全部字段（含 ATT&CK 标签、确认状态、自动处置结果与时间戳），`events` 保存通用事件摘要；启动加载最近 400 条历史告警并延续告警编号，按 `event_retention_days` 清理过期记录（告警上限 20000、事件摘要上限 50000）；演示/关闭时不写库，打开或写入失败回退内存并向界面展示状态；设置页支持查看路径、状态与手动清理 |
| 威胁情报 | `intel.json`（可用 `RANSOM_GUARD_INTEL_PATH` 覆盖） | IOC 订阅的 IP / 域名 / URL / SHA-256 列表、来源、逐源同步状态与在线信誉查询缓存（12 小时 TTL，最多 2000 条），多源同步与查询命中恶意时更新并原子写入 |
| 审计日志 | `audit.log`（超过 5MB 轮转 `audit.log.1`） | 告警、自动/手动处置、封禁决策、配置校验与保存、采集异常、看门狗；演示模式不写；每行格式 `<时间> <内容> #<SHA-256>`，哈希覆盖上一行哈希与当前行正文，轮转后新文件重新起链；`--verify-audit` 校验内容篡改、删除与重排 |
| 告警导出 | `alerts-YYYYMMDD-HHMMSS.json` | 告警中心「导出告警 JSON」写入配置目录 |
| 单实例锁 | `ransom-guard.lock` / `daemon.lock` / `ui.lock` | 内容为 PID；监控实例与后台守护使用独立锁，主界面额外使用 `ui.lock` 防止演示与真实窗口叠加；启动时若锁存在按 PID 存活判断，陈旧锁清理后重建 |

## 8 平台差异与现状限制

- Windows 采集依赖 PowerShell + CIM，每轮约 2 秒；可能受执行策略、权限或 WMI 服务异常影响；PowerShell 失败会进入采集异常提示
- macOS 进程与连接来自 `ps` / `lsof`，命令行解析按首个 token 取可执行路径；lsof 需权限才能看到其他用户进程连接，失败时只保留进程与持久化检测
- macOS 封禁依赖 `route` 且需 root；普通用户运行时记录处置失败；Windows 封禁与结束进程同样需要管理员权限
- 原生 EndpointSecurity 客户端需要 Apple 特批的 `com.apple.developer.endpoint-security.client` entitlement 与受信任签名，无法自签分发：随包 `RansomGuardESF` 已带 entitlement 模板与构建脚本，但无特批证书时会被 AMFI 终止或输出缺失提示，此时回退到 `--esf-feed` 外部事件流并通过 `--esf-response` / stdout 返回 AUTH 决策；Windows 提供 minifilter 驱动骨架与安装脚本，但需自行用 WDK 构建并完成 Microsoft 驱动签名后才能加载，未加载时同样通过 `--esf-feed` / `--esf-response` 接入外部已签名驱动；代码签名通过 `/usr/bin/codesign` 提取并缓存，不依赖 Security Framework；仍无 SQLite 事件存储或特权 Agent/UI 分离，macOS 目标架构与改造路径见 [macOS EDR 架构方案](architecture/macos-edr.md)
- 内存扫描权限：Windows 需管理员权限才能 `OpenProcess` 读取其他进程（受保护进程 / 系统进程会被跳过）；macOS `task_for_pid` 受 SIP 与 entitlement 限制，非 root 或未授权进程会返回明确失败原因，可依赖 `forensics/` 转储扫描兜底；扫描上限单进程 512 MiB、单文件 512 MiB，特征为黑名单/情报 IP 与勒索标记字符串，不做完整 YARA 引擎
- 云端威胁情报依赖外网与第三方服务可用性：默认启用 MalwareBazaar / ThreatFox / URLhaus（未填 abuse.ch Auth-Key 时跳过）、TweetFeed 与 ThreatFeeds.io 免费源聚合，同步时会向上述站点及聚合目录内免费源发起 HTTPS 请求；启用在线查询会把可疑外联 IP / 危险进程哈希发送至 VirusTotal / AbuseIPDB，敏感环境可逐源关闭或仅使用本地 IOC 文件或关闭 `intel_enabled`
- 当前自动处置只覆盖严重告警，高危告警需人工确认；蜜罐文件可能被备份/同步工具修改而误报，已通过忽略元数据事件与 10 分钟去重降低影响
- 自我防护：macOS 使用 `chflags schg/uchg` 不可变标记保护 `/Applications/Ransom Guard.app` 与 LaunchDaemon plist，Windows 使用 `icacls` 对 `C:\Program Files\RansomGuard` 递归拒绝删除 / 改 ACL，并由后台守护线程周期恢复；可阻止常规卸载、删除、篡改，但不属于签名内核驱动级不可终止，持有系统最高权限的恶意管理员仍可能强制解除；授权码采用离线 Ed25519 签名（内置公钥，可用 `RANSOM_GUARD_LICENSE_PUBKEY_HEX` 覆盖），支持 `license` 与 `uninstall` 两种用途及机器码绑定 / 有效期校验，私钥不应随安装包分发
- P8c 集群安全与留存已实现，但仍有边界：Master PostgreSQL 最小 wire 客户端仍不支持数据库连接 TLS（使用 `sslmode=disable`）；原生时间分区/冷归档、可观测性（指标/日志/Trace）与 OTLP/SIEM 导出属于后续阶段；未配置 `--db` / `DATABASE_URL` 时回退内存态，重启数据清空
- P8c 证书采用内置纯 Rust ECDSA P-256 签发（`ransom-guard-master pki`），Agent 证书 CN 必须等于 `agent_id`、Control 证书 CN 必须为 `control:<name>`；吊销按证书序列号列表实时生效；服务端证书/私钥/CA 文件变更自动热加载

## 9 分布式集群（P8b / P8c）

| 角色 / 入口 | 行为 |
|---|---|
| Master（`ransom-guard-master --listen 127.0.0.1:19090 [--db DSN] [--tls-cert/--tls-key/--tls-ca/--tls-revoked] [--retention-*-days] [--retention-interval-secs]`） | gRPC 同端口提供 `AgentGateway.Link` 与 `ControlService`；`--db` / `DATABASE_URL` 启用 PostgreSQL：自动建表并加载 `agents / alerts / policy_versions / hunts / hunt_results / commands / audit_log / audit_anchor / agent_audits`，变更写穿落库，写入失败返回明确 gRPC 错误且不改内存；支持 Agent 注册/心跳、告警幂等入库、策略发布/回滚/漂移、Hunt 分发与结果聚合、命令审批/TTL/nonce/结果、审计哈希链与 Agent 审计归并；P8c `--tls-*` 开启内部 mTLS、吊销检查与证书热加载，保留任务按天清理告警/终态命令/已结束 Hunt 与审计前缀并持久化审计锚点 |
| Control（`ransom-guard-control --listen 127.0.0.1:8284 --master 127.0.0.1:19090 [--token T] [--auth-config 路径] [--master-tls-*] [--listen-tls-*]`） | 无状态 HTTP/HTTPS 边缘，可多副本共享 Master：基础路由 `healthz / overview / agents / alerts / policies`；P8b 路由 `GET /api/v1/policies/drift`、`POST /policies/rollback`、`GET|POST /hunts`、`GET /hunts/:id`、`GET|POST /commands`、`GET /commands/:id`、`POST /commands/:id/approve`、`GET /audit`；P8c 路由 `GET /api/v1/retention`、`POST /api/v1/retention/run`；`GET /stream` SSE 推送 `agent / alert / policy / hunt / command / audit / overview` 事件；`--auth-config` 启用 RBAC/OIDC（静态令牌 + OIDC RS256/ES256/EdDSA），按查看/操作/审批/管理分离权限并用认证主体覆盖 actor；仅 `--token` 为兼容模式 |
| Agent（`ransom-guard --mode agent --master ... --agent-id ... [--demo-alert] [--outbox 路径] [--work-dir 目录] [--demo-data] [--tls-ca/--tls-cert/--tls-key] [--tunnel-addr/--tunnel-subdomain/--tunnel-local/--tunnel-token]`） | 出站连接 Master（可 mTLS），离线时告警/本地审计哈希链/命令结果写入 SQLite outbox，按 `batch_seq` / UUID 幂等补传并在 OutboxAck 后清理；断线指数退避重连；校验并原子应用策略、回报成功/失败；执行 Hunt 并限时分块回传；执行命令前校验 TTL/nonce 与本地护栏（受保护进程、特殊 IP）并去重；可选出站连接 Tunnel Edge 注册 HTTP 隧道 |
| Tunnel Edge（`ransom-guard --mode tunnel-edge --grpc-listen ... --http-listen ... [--domain D] [--token T] [--tls-cert/--tls-key/--tls-ca]`） | 公网 HTTP 反向代理与 Agent 隧道注册：Agent 主动出站注册子域名，Edge 将公网请求经 gRPC 双向流转发到 Agent 本机服务 |
| 远程面板（`ransom-guard --mode panel --control ... [--token T] [--control-ca CA] [--check]`） | 只访问 Control；`--check` 打印总览/Agent/告警/策略漂移/Hunt/命令/审计摘要；无 `--check` 启动 egui 集群视图，展示漂移、Hunt、命令与审计卡片；访问自签 HTTPS Control 时通过 `--control-ca` 指定 CA |
| 一键演练（`ransom-guard-demo-cluster`） | 自动生成演示 PKI，启动 mTLS Master + HTTPS/RBAC Control + 演示 Agent，校验登录鉴权分离、注册/告警、策略发布回滚漂移、Hunt、命令申请/审批执行、保留策略与审计锚点后退出；`--keep-running` 保留进程供手工联调 |

- 协议契约：`proto/common.proto`、`proto/agent.proto`、`proto/control.proto`；JSON 采用 protojson（pbjson）字段命名
- 测试：`tests/cluster_flow.rs` 覆盖鉴权拒绝、Agent 注册/告警、远程面板 `--check`、策略发布 SSE 增量与 Agent 策略回执；`tests/p8b_flow.rs` 覆盖离线 outbox 补传、策略回滚漂移、Hunt、命令审批/双人复核/TTL/本地护栏、审计哈希链与多 Control 副本 SSE；`tests/p8c_flow.rs` 覆盖 mTLS 证书身份绑定/吊销/轮换、Control HTTPS、RBAC 静态令牌与 OIDC JWT/JWKS、保留清理与审计锚点续链；`tests/pg_persistence.rs` 在设置 `TEST_DATABASE_URL` 时对真实 PostgreSQL 验证重启恢复、审计链延续、保留清理锚点与存储失败不伪造成功

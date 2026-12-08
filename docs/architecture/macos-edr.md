# macOS EDR 架构设计方案

Ransom Guard 在 macOS 上的目标架构：以 EndpointSecurity + libproc/sysctl + FSEvents + 代码签名信任链为遥测基础，特权 Agent 与用户态 UI 分离，检测规则、处置决策、执行与证据四段解耦；现状能力见 [概览](../overview.md)，外部参考见 [参考文档](../references.md)

## 1 背景与目标

现状（`platform/mac/`、`core/watch/`、`core/detect/`）：每 2 秒调用 `/bin/ps` 与 `/usr/sbin/lsof` 采集进程与连接，扫描 `LaunchAgents` / `LaunchDaemons` plist，FSEvents 监控配置目录与诱饵文件；命令行规则由 `rules/**` YAML 运行时外部加载，其余检测规则在 `core/detect/` 按条件分支实现，自动处置在 `core/respond/`

现状缺口：

| 缺口 | 影响 |
|---|---|
| 轮询 `ps` / `lsof` | 2 秒窗口内的短命进程（下载器、加密器）采不到；lsof 失败或缺权限时连接不可见 |
| 无代码签名信息 | 无法按 TeamID / signing_id / cdhash 区分可信应用、Ad-hoc 与篡改后的 Bundle，误报与漏报都高 |
| 无 ESF 实时事件 | 批量 rename / write 只能靠 FSEvents 事后合并事件，拿不到操作进程 |
| UI 与采集同进程 | 最小权限困难；LaunchDaemon 无法直接展示 GUI，TCC 权限难以按组件分配 |
| 无持久化状态与证据链 | 告警只保存在内存（重启丢失），无法做事件序列关联、案件取证与防篡改审计 |

目标：

- 采集：ESF（实时行为）+ libproc/sysctl（快照与网络归属）+ FSEvents（文件）+ 代码签名（信任基线）
- 检测：Sigma 风格 YAML 规则外置，支持单事件、序列关联、窗口聚合与实体信誉
- 响应：仅高置信度严重告警自动处置；执行前校验 `audit_token` / 启动时间 / `cdhash`；IP 封禁带 TTL 可回滚
- 交付：Developer ID 签名 + 公证；LaunchDaemon 跑特权 Agent，用户态 UI 通过本地 IPC 访问；无 ESF entitlement 时按 Full / Lite 降级运行

非目标：内核扩展（kext）；内存扫描与查杀引擎；云端威胁情报平台；替换系统自带安全能力。

## 2 现状盘点

| 能力 | 位置 | 现状 | 目标 |
|---|---|---|---|
| 进程与命令行 | `platform/mac/proc.rs` `parse_ps` | `/bin/ps -axww -o pid=,ppid=,command=` 解析 | `libproc` + `sysctl KERN_PROCARGS2`，补 uid/gid/start_time/audit_token |
| TCP 连接归属 | `platform/mac/net.rs` `collect_connections` | `/usr/sbin/lsof -nP -iTCP -sTCP:ESTABLISHED -Fpcn` | `net.inet.tcp.pcblist_n` / `proc_pidfdinfo`，无外部进程 |
| 代码签名 | `platform/mac/signature.rs`、`core/detect/signature_policy.rs` | `/usr/bin/codesign -dv --verbose=4` 解析 `Identifier` / `TeamID` / `SigningID` / `CDHash` / 证书链并缓存；`rules/signature/*.yaml` 规则判定（binary / team_id / signing_id / cdhash / identifier） | Security Framework 提取 `signing_id` / `team_id` / `cdhash` / `is_platform` / `is_notarized` / `hardened_runtime` |
| 持久化 | `platform/mac/plist.rs` `collect_launchd_services`、`core/watch/persistence.rs` | 扫描 LaunchAgents / Daemons plist；FSEvents 监听目录 | 增加 BTM 登录项、cron/at、`authorized_keys`、shell rc、sudoers、TCC.db 基线与差异 |
| 文件监控与蜜罐 | `core/watch/manager.rs`（`burst.rs` / `canary.rs`）、`core/esf.rs` | FSEvents + `.ransomguard_canary_*`；10 秒突发；10 分钟去重；`--esf-feed` 外部 JSONL 事件流接入 exec/rename/write/unlink | 原生 ESF 客户端（需 Apple 特批 entitlement）；文件事件按 PID 归属；蜜罐随机化文件名与内容指纹 |
| 检测规则 | `core/detect/`、`rules/**` | 命令行特征规则 YAML 外置运行时加载；签名策略 `rules/signature/*.yaml`；进程/7045/服务/网络规则仍按条件分支实现 | Sigma 子集规则引擎 + 热加载 + 版本回滚 |
| 处置 | `core/respond/{policy,executor,guard}.rs`、`platform/mac/response.rs` | 仅严重告警自动；`audit_token` 无；kill 前校验 `proc_pidpath`；`route` 黑洞需 root | `audit_token`/启动时间/cdhash 校验；Decision + Bouncer 带 TTL 与回滚；取证包 |
| 存储与审计 | `model.rs` | 告警在内存（上限 400），审计日志纯文本（5MB 轮转） | SQLite WAL 保存事件/告警/案件；审计哈希链防篡改 |
| 进程模型 | `main.rs` | 单进程 UI + 采集线程 + 监控线程 | 特权 Agent（LaunchDaemon）与用户态 UI 分离，本地 IPC 鉴权 |

## 3 权限与能力分层

### 3.1 模式矩阵

| 模式 | 依赖权限 | 可采集内容 | 可处置内容 |
|---|---|---|---|
| Lite | 普通用户 | 当前用户进程（libproc）、自有连接、可读目录的 FSEvents、蜜罐、可读 plist | 告警；结束当前用户权限内进程 |
| Full | root + Full Disk Access（建议 MDM PPPC 授予） | 全量进程与命令行、全量 TCP 连接归属、系统级 launchd / 持久化项、受限目录文件事件 | 结束进程树、IP 封禁、取证包 |
| ESF | root + FDA + Apple 批准的 `com.apple.developer.endpoint-security.client` | `ES_EVENT_TYPE_NOTIFY_*` 实时事件：exec / fork / exit、open / write / rename / unlink / create、signal、setuid / setgid、mount、kext 等 | 实时行为检测；可选 `ES_EVENT_TYPE_AUTH_*` 阻断（默认关闭） |
| Managed | 上述 + 中心端 + mTLS | 全量遥测上报、规则/IOC 下发、全网 hunt | 统一策略编排、案件管理与 SIEM 导出；角色划分见 [分布式架构设计](distributed.md) |

### 3.2 平台约束

- macOS 没有 eBPF；内核行为观测对应 EndpointSecurity（用户态系统扩展），不使用 kext
- ESF client 需要 Apple 审批的 entitlement，无法自签分发；以 System Extension 形式交付
- TCC 限制读取其他用户进程与 Documents / Desktop / Downloads 等受限目录，需要 Full Disk Access；LaunchDaemon 不继承用户会话的 TCC 授权，需 MDM PPPC 或系统设置手动授予
- LaunchDaemon 运行在系统域不能直接显示 GUI；界面与特权操作分离，通过 Unix Domain Socket 通信并用 peer credential + 命令白名单校验
- Network Extension（DNS 遥测、按流阻断）需要 `com.apple.developer.networking.networkextension` entitlement 与用户/MDM 批准
- 分发要求 Developer ID 签名、Hardened Runtime 与公证（notarization）

### 3.3 数据源

| 数据源 | API / 工具 | 权限 | 用途 |
|---|---|---|---|
| 进程列表与路径 | `libproc`：`proc_listpids` / `proc_pidpath` / `proc_pidinfo` | 全量需 root | 进程快照与父子关系 |
| 命令行参数 | `sysctl KERN_PROCARGS2` | 全量需 root | 命令行规则 |
| 代码签名 | Security Framework：`SecCodeCopyGuestWithAttributes` / `SecCodeCopySigningInformation` | 基础可用 | 签名身份、TeamID、cdhash、公证与 Hardened Runtime |
| TCP 连接归属 | `sysctl net.inet.tcp.pcblist_n` / `proc_pidfdinfo` | 全量需 root | socket→PID 映射 |
| 实时行为事件 | EndpointSecurity：`es_new_client` / `es_subscribe` | ESF entitlement | exec/file/rename/signal/mount 等 |
| 文件变更 | FSEvents（`notify` 在 macOS 的实现） | 按目录 TCC | 递归目录监控、蜜罐 |
| 持久化 | 扫描 `LaunchAgents` / `LaunchDaemons` / BTM / cron / ssh / rc / TCC / sudoers | FDA / root | 持久化检测与基线差异 |
| 网络扩展（可选） | Network Extension：NEFilter / DNS Proxy | NE entitlement | 精确 DNS 遥测与流量阻断 |

## 4 总体架构

```mermaid
flowchart TB
  subgraph T["采集层"]
    ESF["ESF Collector<br/>exec/file/rename/..."]
    PROC["Process & Net<br/>libproc / sysctl / SecCode"]
    FS["FSEvents + Persistence<br/>launchd / cron / ssh / rc"]
    CANARY["Canary Manager<br/>诱饵蜜罐"]
    HEALTH["Health Monitor<br/>权限 / 存活 / 完整性"]
  end

  subgraph B["事件总线"]
    NORM["Normalizer"]
    ENRICH["Enricher<br/>签名 / 进程树 / 审计令牌"]
    BUS["有界 Channel / Ring Buffer"]
  end

  subgraph D["检测引擎"]
    RULES["规则引擎<br/>单事件 / 序列 / 聚合"]
    STATE["状态存储<br/>进程表 / 文件窗口 / IOC / 白名单"]
    RISK["风险评分 / 去重"]
  end

  subgraph R["响应与存储"]
    POLICY["Policy Planner"]
    EXEC["Response Executor<br/>校验后 kill / block TTL / 取证包"]
    STORE["SQLite WAL + 审计哈希链"]
  end

  subgraph C["控制面"]
    UI["egui 控制台"]
    CLI["CLI"]
    REMOTE["中心端 / SIEM"]
  end

  ESF --> NORM
  PROC --> NORM
  FS --> NORM
  CANARY --> NORM
  HEALTH --> STORE
  NORM --> ENRICH --> BUS --> RULES
  STATE --> RULES
  RULES --> RISK --> POLICY
  POLICY --> EXEC
  EXEC --> STORE
  RULES --> STORE
  STORE --> UI
  STORE --> CLI
  STORE --> REMOTE
```

### 4.1 采集层

- ESF Collector：系统扩展内订阅 NOTIFY 事件；AUTH 事件仅作为可选阻断能力，默认关闭
- Process / Snapshot Collector：libproc + sysctl 获取进程、参数、uid/gid、启动时间；`proc_pidfdinfo` 或 TCP pcblist 映射连接归属
- Signature Enricher：对每个新 exec 的进程解析签名，缓存 `cdhash`；进程退出时按 `start_time` 淘汰缓存
- File & Persistence Watcher：FSEvents 负责无特权目录监控；ESF 模式以文件事件为主、FSEvents 兜底；持久化目录做启动基线 + 变更检测
- Canary Manager：在 Documents / Desktop / Downloads / 共享目录布置随机命名诱饵，保存路径、内容哈希与创建时间；蜜罐事件直接升级为严重
- Health Monitor：采集器存活、FDA/TCC 授权、ESF 连接状态、配置与规则哈希、二进制签名自检

### 4.2 事件总线与富化

- 统一事件模型见第 5 节；采集线程写入有界 Channel，落盘与 UI 读取分离
- 背压：文件事件按 `(pid, path)` 合并；同 PID 高频事件限速；丢弃时计数并写审计
- 富化：补充祖先进程链、签名信任等级、`audit_token`、文件敏感级别、IOC 命中结果
- 原始事件按保留策略落 SQLite 摘要；原始 payload 仅存案件目录

### 4.3 检测引擎

- 规则从 `rules/macos/*.yaml` 加载，编译为内部匹配 AST；文件变更后校验并热替换，失败保留旧版本并记录告警
- 规则类型：单事件匹配；窗口内序列关联；同 PID 窗口聚合；实体信誉（TeamID / signing_id / cdhash / 路径白名单）
- 状态存储：PID+start_time → 进程节点；滑动窗口计数器；IOC 集合（IP/域名/路径/哈希/cdhash）；告警去重与人工加白
- 评分：严重性权重 + 攻击阶段 + 签名可信度修正；仅严重且高置信度进入自动响应，其余进入告警列表

### 4.4 响应与存储

- Policy Planner 输出动作：`alert_only`、`kill_tree`、`block_ip`、`forensic_bundle`
- Response Executor：结束进程前核验 `audit_token` / 启动时间 / `cdhash`；封禁 IP 采用 Decision（含 TTL）+ Bouncer；执行结果写审计与告警
- Store：SQLite WAL 保存告警、案件、规则版本、决策与事件摘要；审计日志每条带前一条哈希，启动时校验；超阈值轮转
- 取证包：进程树、打开文件、连接、持久化差异、相关日志、样本哈希与路径，写入案件目录与告警关联

### 4.5 控制面

- 特权 Agent 启动 `--daemon` 模式，监听 `/var/run/ransomguard.sock`（root 所有，权限 0600，客户端组可读；校验 peer credential 与签名要求）
- UI 通过 IPC 获取快照与下发白名单内命令（确认、结束 PID、封禁 IP、导出取证包）；Agent 重新校验参数与权限后执行
- CLI：`--check` 只读体检、`--hunt` 本地规则查询、`--demo` 演示数据、`--watchdog` 看门狗
- 远程（可选）：mTLS 上报中心端；策略/IOC 下发；OTLP/JSONL/Syslog 导出到 Wazuh/Elastic/SIEM

## 5 数据模型

```rust
struct CodeSig {
    signing_id: Option<String>,
    team_id: Option<String>,
    cdhash: Option<String>,
    is_platform: bool,
    is_notarized: bool,
    hardened_runtime: bool,
}

struct ProcessCtx {
    pid: u32,
    ppid: u32,
    start_time: u64,
    uid: u32,
    gid: u32,
    path: String,
    name: String,
    args: Vec<String>,
    audit_token: Option<AuditToken>,
    code_sig: CodeSig,
    ancestry: Vec<PidRef>,
}

enum EventKind {
    ProcessExec, ProcessExit, ProcessFork,
    FileCreate, FileWrite, FileRename, FileUnlink, FileSetAttr,
    NetworkConnect, BlockDecision,
    PersistenceChange,
    CanaryTouched,
    AuthDecision,
}

struct Event {
    ts: u64,
    host_id: String,
    kind: EventKind,
    process: Option<ProcessCtx>,
    file: Option<FileEvent>,
    net: Option<NetEvent>,
    persistence: Option<PersistenceEvent>,
    raw: Option<Vec<u8>>,
}
```

- 涉及处置的实体必须携带稳定身份（`start_time` + `audit_token` + `cdhash`），禁止仅凭 PID 操作
- `ProcessCtx.ancestry` 保存祖先进程链，支持浏览器/Office → shell → 下载器类行为链检测
- 事件可序列化为 JSONL 用于导出、回放测试与中心端接入

## 6 检测体系

### 6.1 规则格式

```yaml
id: mac-persist-launchagent-temp
title: launchd 持久化指向可疑目录
level: high
logsource: { product: macos, category: persistence }
detection:
  creation:
    event: [file.create, file.write, file.rename]
    path_glob: ["/Library/LaunchDaemons/*.plist",
                "/Library/LaunchAgents/*.plist",
                "~/Library/LaunchAgents/*.plist"]
  suspicious_program:
    content_any: ["/tmp/", "/private/tmp/", "/Users/Shared/"]
  condition: creation and suspicious_program
tags: [attack.persistence, attack.t1543.001]
response: alert_only
```

### 6.2 检测场景

| 维度 | 检测点 |
|---|---|
| 进程 | `/tmp`、`/private/tmp`、`/var/tmp`、`/Users/Shared`、`~/Library/Caches`（排除 `.app/Contents/MacOS` 更新器）执行；未签名 / Ad-hoc / 签名身份与 Bundle 不一致；浏览器 / Office / 邮件派生子 shell；`curl \| sh`、`osascript do shell script`、临时目录 python/node |
| 持久化 | LaunchAgent / LaunchDaemon 新增或修改且程序指向可疑目录；Login Items / BTM 变更；cron/at、`authorized_keys`、shell rc、sudoers、TCC.db、配置描述文件修改；`launchctl bootstrap/load` 可疑路径 |
| 防御规避 | `csrutil disable`、`spctl --master-disable`、`socketfilterfw --setglobalstate off`、`pfctl -d`、`tmutil deletelocalsnapshots`、移除 quarantine 属性、篡改安全工具 |
| 勒索行为 | 蜜罐被触碰；同 PID 10 秒内批量 rename/write/create；勒索后缀；删除快照与批量写入同时发生（序列规则） |
| 网络 | 黑名单 C2 IP/域名（带 TTL 的 Decision）；可疑目录程序外联 443；周期性 beacon 聚合；DNS 可选走 Network Extension 或 Unified Log |
| 提权与访问 | `setuid/setgid`、异常挂载、kext/System Extension 加载、异常访问敏感目录 |

### 6.3 误报控制

- 内置基线：Apple 平台签名进程、已公证主流应用与更新器（`*.app/Contents/MacOS/*`）、已知开发工具路径
- 规则支持置信度与 `alert_only`；高危告警默认人工确认
- 支持按路径 / TeamID / cdhash 加白并写入审计；`--demo` 与本地回放用于上线前验证规则
- 文件事件判定排除本程序数据目录与元数据/访问事件

## 7 响应与安全护栏

| 项 | 规则 |
|---|---|
| 身份校验 | 执行前比对 `audit_token` / 启动时间 / `cdhash` 与检测时一致；不一致放弃并记录 |
| 保护名单 | 拒绝结束自身、PID ≤ 8、关键系统进程（`launchd`、`WindowServer`、`loginwindow`、`securityd`、`trustd` 等）、Apple 平台签名进程 |
| 自动处置范围 | 仅严重且高置信度告警；`--demo` 与 `--check` 永不处置；`auto_kill` / `auto_block_ip` 独立开关 |
| 可回滚 | IP 封禁为带 TTL 的 Decision，Bouncer 按 TTL 自动移除；记录规则名/路由，支持手动撤销 |
| 取证与审计 | 严重告警生成案件目录；审计哈希链可按启动时间校验；告警 JSON、事件 JSONL 导出 |
| 自保护 | launchd `KeepAlive` + `--watchdog`；单实例锁；配置与规则目录 root 所有（0600/0700）；启动校验二进制签名与规则哈希 |
| 健康可见 | 采集失败、权限缺失、ESF 断连在 UI 顶部与健康页显示，不静默降级 |

## 8 模块改造

目标工程结构与分层依赖见 [工程改造计划](implementation-plan.md)；macOS 侧已拆出 `platform/mac/{collect,proc,net,plist,fs,response}.rs`、`core/watch/{manager,filters,canary,burst,persistence}.rs` 与 `core/collect/{service,demo,snapshot}.rs`

| 现有文件 | 改造方式 | 目标位置 |
|---|---|---|
| `platform/mac/proc.rs`、`net.rs` | P3 用 `libproc` / `sysctl` / socket 表替代 `ps` / `lsof` 主路径，保留外部命令 fallback；新增 `signature.rs` 提取 SecCode | `platform/mac/` |
| `core/watch/` | P6 增加 BTM / cron / ssh / shell rc / sudoers 基线；蜜罐随机命名与内容指纹 | `core/watch/` |
| `core/detect/` | P4 将进程/持久化/网络条件规则迁入 Sigma 子集引擎，增加 `matcher.rs` / `condition.rs` / `hunt.rs` 与规则热加载 | `core/detect/` |
| `core/respond/` | P5 增加 Decision + Bouncer、取证包与 `audit_token` / `cdhash` 身份校验 | `core/respond/`、`platform/mac/response.rs` |
| `main.rs` | 拆分运行模式、单实例、看门狗、采集循环到 `app/` | `app/` |
| `ui.rs` | 按视图拆分为 overview / alerts / process / network / response / settings / health | `ui/` |

- Cargo feature：`esf`、`pf-bouncer`、`network-extension`；默认构建不依赖特权 entitlement
- 依赖建议：`objc2` 或最小 FFI、`rusqlite`（WAL）、YAML 解析库、`sha2` / `hmac`、`serde_json`、`notify`、`eframe` / `egui`

## 9 部署与权限清单

| 项 | 内容 |
|---|---|
| 代码签名 | Developer ID Application + Hardened Runtime |
| 公证 | notarization + stapling |
| ESF entitlement | `com.apple.developer.endpoint-security.client`（向 Apple 申请，System Extension 形式） |
| Network Extension（可选） | `com.apple.developer.networking.networkextension` |
| 守护进程 | `/Library/LaunchDaemons/com.ransomguard.agent.plist`：`ProgramArguments=[/Library/Application Support/RansomGuard/ransom-guard, --daemon]`，`RunAtLoad=true`，`KeepAlive=true`，root 运行 |
| 用户界面 | `.app` 或登录项启动，普通用户运行，通过本地 IPC 连接 Agent |
| 权限授权 | MDM PPPC 配置预授予 Full Disk Access、System Extension 允许、通知与后台项目；个人设备首次运行手动授权 |
| 配置与规则 | `/Library/Application Support/RansomGuard/`，root 所有，0600/0700；规则目录签名校验与版本回滚 |
| 封禁执行器 | `route` 黑洞（默认，需 root）/ PF anchor（可选，需预配置 anchor）/ Network Extension（远期） |
| 看门狗 | launchd `KeepAlive` + `--watchdog` |

## 10 分阶段落地

| 阶段 | 目标 | 交付与验收 |
|---|---|---|
| 1 单机加固 | 规则外置、原生采集、误报受控 | YAML 规则热加载；`libproc/sysctl` 替代 `ps`/`lsof`；签名与 TeamID 提取；回归测试覆盖进程/连接/蜜罐/持久化，`--check` 保持只读 |
| 2 特权 Agent | 权限与界面分离、完整闭环 | `--daemon` + 本地 IPC + peer 校验；root LaunchDaemon；SQLite + 审计哈希链；Decision/Bouncer 带 TTL 与回滚；取证包可导出 |
| 3 ESF Full | 实时高保真行为检测 | ESF entitlement 与系统扩展；NOTIFY 事件接入；批量写入/改名序列规则；可选 AUTH 阻断；MDM/PPPC 与自保护验收 |
| 4 Managed | 可选中心化与编排 | mTLS 上报、策略/IOC 下发、全网 hunt、SIEM/OTLP 导出、案件与 Playbook |

## 11 边界与验证

- ESF entitlement 需 Apple 审批，无法自签分发；无 entitlement 时降级 Full / Lite
- Network Extension 与 PF 封禁配置侵入性强；`route` 黑洞只覆盖单 IP 且需 root
- 用户态方案无法对抗拥有 root / SIP 级权限的攻击者；TCC/FDA 未授权时可见性显著下降
- 跨平台保持能力对齐：Windows 与 macOS 使用同一事件模型与规则语义，采集实现分开
- 验证：单元测试覆盖解析、规则匹配、签名校验、IP 校验、配置清洗与审计哈希链；macOS 13+ Intel / Apple Silicon 虚拟机验证 ESF 事件流、TCC 授权与封禁回滚；端到端使用蜜罐触碰、批量改名、伪持久化 plist、无签名临时目录程序与本地模拟 C2 连接，不使用真实恶意样本

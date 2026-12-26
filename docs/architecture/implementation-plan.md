# Ransom Guard 工程改造计划

按 [macOS EDR 架构方案](macos-edr.md) 落地；工程结构遵循「入口只做装配、按领域拆分」：入口只做装配、按真实领域拆 `core`、`model` 按实体/属性拆文件、`constants` 按域拆文件、`infra` / `repository` / `ui` 独立；现状见 [概览](../overview.md)

## 1 改造原则

| 原则 | 落地方式 |
|---|---|
| 入口只装配 | `src/main.rs` 只调用 `app::run()`；模式分发、单实例、看门狗、线程启动全部在 `src/app/` |
| 按真实领域分模块 | `core/collect`、`core/event`、`core/detect`、`core/respond`、`core/watch`、`core/audit`、`core/overview`、`core/health`，不按技术分层堆大文件 |
| 一实体/属性一文件 | `model/` 下 `process.rs`、`connection.rs`、`alert.rs`、`decision.rs`、`settings.rs` 等；`ui/views/` 按页面拆文件 |
| 常量按域拆 | `constants/` 下 `limits.rs`、`protected.rs`、`paths.rs`、`severities.rs`、`network.rs`、`storage.rs` |
| 逻辑与测试同名对应 | 每个模块文件内 `#[cfg(test)] mod tests` 或 `tests/<domain>.rs`，改造不降覆盖率 |
| 具体类型优先 | 不为单个调用点造窄粒度 trait；跨平台仅保留 `platform` 模块分发与必要的 Bouncer 执行器抽象 |
| 单步可回滚 | 每阶段先骨架迁移保持行为不变，再切换实现；原 `ps` / `lsof` 与内置规则保留为 fallback |

## 2 目标工程结构

```text
ransom-guard/
├── Cargo.toml
├── README.md
├── config/
│   └── rules/
│       ├── macos/
│       │   ├── process.yaml
│       │   ├── command.yaml
│       │   ├── persistence.yaml
│       │   ├── defense-evasion.yaml
│       │   ├── ransomware.yaml
│       │   └── network.yaml
│       └── windows/
│           ├── process.yaml
│           ├── command.yaml
│           ├── persistence.yaml
│           ├── defense-evasion.yaml
│           └── network.yaml
├── docs/
│   ├── README.md
│   ├── overview.md
│   ├── references.md
│   ├── architecture/
│   │   ├── macos-edr.md
│   │   └── implementation-plan.md
│   ├── integration/
│   │   ├── ipc.md                  # UI ↔ Agent 协议与鉴权
│   │   └── rules.md                # YAML 规则格式与字段
│   └── operations/
│       └── deployment.md           # 签名、公证、LaunchDaemon、PPPC、排障
└── src/
    ├── main.rs                     # 仅装配入口（对应 cmd/dashboard）
    ├── app/
    │   ├── mod.rs
    │   ├── bootstrap.rs            # 目录创建、日志、版本与平台信息
    │   ├── runtime.rs              # 采集循环、监控启动、线程生命周期
    │   ├── instance_lock.rs        # 单实例锁与陈旧锁清理
    │   ├── watchdog.rs             # --watchdog
    │   ├── daemon.rs               # --daemon（P6）
    │   └── modes/
    │       ├── mod.rs
    │       ├── gui.rs
    │       ├── check.rs            # --check 只读体检
    │       └── demo.rs             # --demo
    ├── config/
    │   ├── mod.rs
    │   ├── paths.rs                # config_dir / config_path / audit_path / lock_path
    │   ├── load.rs
    │   ├── sanitize.rs             # IP / 目录 / 后缀 / 阈值清洗
    │   └── save.rs                 # 原子写入
    ├── constants/
    │   ├── mod.rs
    │   ├── limits.rs               # 去重容量、阈值边界、分页/导出上限
    │   ├── severities.rs           # 风险权重与级别
    │   ├── protected.rs            # Windows / macOS 受保护进程名
    │   ├── paths.rs                # 文件名、默认监控目录、持久化目录
    │   ├── network.rs              # 默认黑名单、端口、规则名前缀
    │   ├── extensions.rs           # 默认勒索后缀
    │   ├── storage.rs              # 审计轮转大小、保留策略
    │   ├── canary.rs               # 蜜罐前缀、默认文件名
    │   └── rules.rs                # 规则文件目录与内置规则标识
    ├── model/
    │   ├── mod.rs
    │   ├── process.rs
    │   ├── connection.rs
    │   ├── service.rs
    │   ├── event.rs
    │   ├── snapshot.rs
    │   ├── code_sig.rs             # P3：签名身份
    │   ├── alert.rs
    │   ├── decision.rs             # P5：封禁决策（TTL）
    │   ├── case.rs                 # P5：案件与取证包
    │   ├── risk.rs
    │   ├── settings.rs
    │   ├── shared.rs               # 共享状态与告警去重
    │   ├── whitelist.rs            # P3：白名单条目
    │   └── health.rs               # 运行健康状态
    ├── core/
    │   ├── mod.rs
    │   ├── util/
    │   │   ├── mod.rs
    │   │   ├── text.rs             # 截断等文本工具
    │   │   └── time.rs             # 时间格式化
    │   ├── collect/
    │   │   ├── mod.rs
    │   │   ├── service.rs          # 采集调度与错误降级
    │   │   ├── snapshot.rs         # 快照合并与 warnings
    │   │   └── demo.rs             # 演示数据（按域拆函数）
    │   ├── event/
    │   │   ├── mod.rs
    │   │   ├── normalizer.rs       # 平台原始事件 → 统一 Event
    │   │   ├── enricher.rs         # 进程树 / 签名 / IOC 富化
    │   │   ├── process_tree.rs     # 祖先链与子孙树
    │   │   └── bus.rs              # 有界队列与背压
    │   ├── detect/
    │   │   ├── mod.rs
    │   │   ├── engine.rs           # 规则加载、热更新、执行
    │   │   ├── schema.rs           # Sigma 子集 YAML 结构
    │   │   ├── matcher.rs          # 字段匹配（glob / 正则 / CIDR / 集合）
    │   │   ├── condition.rs        # 单事件 / 序列 / 窗口聚合
    │   │   ├── registry.rs         # 规则目录、版本与回滚
    │   │   ├── dedup.rs            # 时间桶去重
    │   │   ├── whitelist.rs
    │   │   ├── score.rs            # 风险分与置信度
    │   │   ├── rules_process.rs    # 内置兜底：进程规则
    │   │   ├── rules_command.rs    # 内置兜底：命令行规则
    │   │   ├── rules_persistence.rs
    │   │   ├── rules_network.rs
    │   │   └── hunt.rs             # --hunt 本地查询（P4）
    │   ├── respond/
    │   │   ├── mod.rs
    │   │   ├── policy.rs           # 告警 → 动作决策
    │   │   ├── guard.rs            # IP / 受保护进程 / 身份校验
    │   │   ├── executor.rs         # 调用平台执行并落审计
    │   │   ├── bouncer.rs          # Bouncer 抽象与 TTL 到期回收
    │   │   ├── forensics.rs        # 取证包
    │   │   └── playbook.rs         # 响应链：确认→取证→处置→通知（P5）
    │   ├── watch/
    │   │   ├── mod.rs
    │   │   ├── manager.rs          # 监控线程与事件循环
    │   │   ├── filters.rs          # 元数据/自身目录过滤、后缀匹配
    │   │   ├── canary.rs           # 诱饵创建与校验
    │   │   ├── burst.rs            # 10 秒滑动窗口
    │   │   └── persistence.rs      # launchd plist / 持久化目录变更
    │   ├── audit/
    │   │   ├── mod.rs
    │   │   ├── log.rs              # 文本审计与轮转
    │   │   ├── chain.rs            # 哈希链（P2）
    │   │   └── export.rs           # 告警 JSON / 事件 JSONL
    │   ├── overview/
    │   │   ├── mod.rs
    │   │   └── dashboard.rs        # 风险趋势、计数、未确认数（对应 dashboard 看板聚合）
    │   └── health/
    │       ├── mod.rs
    │       └── status.rs           # 采集/监控/权限/存储健康
    ├── platform/
    │   ├── mod.rs                  # 平台分发接口
    │   ├── win/
    │   │   ├── mod.rs
    │   │   ├── collect.rs          # PowerShell / CIM
    │   │   ├── process.rs          # 镜像校验、存活探测
    │   │   ├── response.rs         # taskkill / netsh
    │   │   └── persist.rs          # 7045 / 服务解析
    │   ├── mac/
    │   │   ├── mod.rs
    │   │   ├── collect.rs
    │   │   ├── proc.rs             # libproc + sysctl
    │   │   ├── net.rs              # socket→pid
    │   │   ├── signature.rs        # SecCode / SecStaticCode
    │   │   ├── plist.rs            # launchd plist 解析
    │   │   ├── fs.rs               # 持久化目录与基线
    │   │   ├── response.rs         # 身份校验 + kill / route / pf
    │   │   └── esf.rs              # EndpointSecurity（feature = "esf"）
    │   └── other.rs
    ├── infra/
    │   ├── mod.rs
    │   ├── cmd.rs                  # 绝对路径系统命令执行（隐藏窗口/空 stdin）
    │   ├── store/
    │   │   ├── mod.rs
    │   │   ├── sqlite.rs           # 连接、WAL、事务
    │   │   ├── migrations.rs
    │   │   └── schema.rs
    │   ├── ipc/
    │   │   ├── mod.rs
    │   │   ├── protocol.rs         # 请求/响应 DTO
    │   │   ├── server.rs
    │   │   ├── client.rs
    │   │   └── peer_auth.rs        # peer credential / 签名校验
    │   └── keychain.rs             # 审计 HMAC 密钥（P5）
    ├── repository/
    │   ├── mod.rs
    │   ├── alert_repo.rs
    │   ├── event_repo.rs
    │   ├── case_repo.rs
    │   ├── decision_repo.rs
    │   └── rule_repo.rs
    ├── server/
    │   ├── mod.rs
    │   ├── dto.rs                  # UI/CLI 视图 DTO
    │   └── service.rs              # 查询与命令服务（对应 dashboard internal/server/service）
    └── ui/
        ├── mod.rs                  # eframe App 装配
        ├── theme.rs
        ├── state.rs                # UI 状态与数据快照
        ├── widgets.rs
        └── views/
            ├── mod.rs
            ├── overview.rs
            ├── alerts.rs
            ├── processes.rs
            ├── connections.rs
            ├── response.rs         # 处置记录 / 案件
            ├── settings.rs
            └── health.rs
```

### 2.1 P8a 集群骨架新增结构

完整目标见 [分布式架构设计](distributed.md) 第 9.2 节；P8a + P8b + P8c 已落地以下结构，其余保持现有单机结构不动：

```text
proto/
├── common.proto                  # 严重级别、状态枚举、Agent/告警/总览/策略/漂移/Hunt/命令/审计/保留策略消息
├── agent.proto                   # AgentGateway 双向流：注册/心跳/告警批次/策略回执/outbox ack/Hunt/命令/审计
└── control.proto                 # ControlService：总览/Agent/告警/策略/回滚/漂移/Hunt/命令审批/审计/保留策略/事件流
src/
├── lib.rs                        # 共享库入口（多 bin 复用）
├── protocol/mod.rs               # prost + pbjson 生成绑定与 JSON 辅助
├── security/                     # P8c：pki（ECDSA P-256 证书签发/解析/PKI CLI）、tls（异步 rustls 传输层/HTTPS/gRPC 连接）
├── bin/
│   ├── ransom-guard-master.rs    # Master mTLS gRPC（--db 可选 PostgreSQL、pki 子命令、保留策略）
│   ├── ransom-guard-control.rs   # Control 无状态 HTTPS/HTTP/SSE 边缘（mTLS 连 Master、RBAC/OIDC）
│   └── ransom-guard-demo-cluster.rs # 一键演练：mTLS Master + HTTPS/RBAC Control + 模拟 Agent（P8c 全链路）
├── main.rs                       # 主程序：Standalone / Panel / Agent（含 Tunnel）/ Tunnel Edge
├── agent/                        # mod、outbox（SQLite）、policy_sync、hunt、commands
├── master/                       # state（保留策略/审计锚点）、agent_gateway（证书身份绑定）、control_service、pg、store
├── controlapi/                   # http、proxy、sse、auth（RBAC）、oidc（JWT/JWKS）、errors
└── ui/remote.rs                  # Panel 远程模式（只访问 Control，支持 --control-ca，展示漂移 / Hunt / 命令 / 审计）
tests/
├── cluster_flow.rs               # P8a 注册/告警/策略/SSE
├── p8b_flow.rs                   # P8b 策略回滚、Hunt、命令审批/TTL/护栏、审计链、多 Control、离线补传
├── p8c_flow.rs                   # P8c mTLS 身份/吊销/轮换、Control HTTPS、RBAC/OIDC、保留清理与审计锚点
└── pg_persistence.rs             # 真实 PostgreSQL 持久化重载、保留锚点与存储失败不伪造成功（TEST_DATABASE_URL 驱动）
```

## 3 现有文件去向

| 现有文件 | 迁移到 | 说明 |
|---|---|---|
| `src/main.rs` | `src/main.rs` + `src/app/*` | 参数解析、模式分发、单实例、看门狗、采集线程迁入 `app` |
| `src/model.rs` | `src/domain/*` + `src/config/*` + `src/domain/constants/*` + `src/services/audit/*` + `src/util/*` | 结构按实体拆文件；配置读写/清洗独立；审计、导出与通用纯函数独立 |
| `src/collect.rs` | `src/engine/sensors/collect/*` | 采集调度与演示数据分开 |
| `src/detect.rs` | `src/engine/detect/*` + `core/respond/*` + `rules/**` | 命令行规则外置 YAML 运行时加载；检测按进程/命令行/持久化/网络拆文件；自动处置迁到 `respond` |
| `src/response.rs` | `src/engine/respond/{guard,policy,executor}.rs` | IP / 受保护进程 / 规则名校验与自动处置执行 |
| `src/watcher.rs` | `src/engine/sensors/watch/*` | 监控线程、过滤、蜜罐、突发、持久化监听拆文件 |
| `src/platform/mod.rs`、`mac.rs`、`win.rs`、`other.rs` | `src/platform/**` | 按 OS、采集/进程/响应/持久化拆文件 |
| `src/ui.rs` | `src/ui/*` | 主题、状态、组件、7 个页面视图拆文件 |
| 无 | `src/infra/*`、`src/repository/*`、`src/server/*` | 存储、IPC、查询服务新增层 |

## 4 参考项目能力落位

| 参考项目 | 借鉴能力 | 落位模块 / 文件 | 阶段 |
|---|---|---|---|
| Velociraptor | 采集与规则解耦、事件 Artifact 风格规则、离线取证包、Hunt 查询 | `core/detect/registry.rs`、`core/detect/hunt.rs`、`core/respond/forensics.rs` | P1 / P4 / P5 |
| osquery / Fleet | 统一端侧实体模型、策略查询与基线 | `model/process.rs` 等实体模型、`core/detect/whitelist.rs`、`server/service.rs` | P1 / P3 |
| Tracee / Tetragon / Falco | 进程树上下文、行为规则与关联 | `core/event/process_tree.rs`、`core/event/enricher.rs`、`core/detect/condition.rs` | P3 / P4 |
| CrowdSec | Decision（TTL）+ Bouncer 执行器、白名单 | `model/decision.rs`、`core/respond/bouncer.rs`、`repository/decision_repo.rs` | P5 |
| Canarytokens / OpenCanary | 多类型诱饵、随机命名、触发即告警 | `core/watch/canary.rs`、`constants/canary.rs` | P5 |
| SigmaHQ | YAML 规则 schema、ATT&CK 标签、热加载 | `core/detect/schema.rs`、`matcher.rs`、`condition.rs`、`rules/**` | P1 / P4 |
| Wazuh | Active Response 与审计闭环 | `core/respond/policy.rs`、`executor.rs`、`core/audit/chain.rs` | P5 |
| Elastic Security | 告警分级、时间线与 ATT&CK 展示、风险分 | `core/overview/dashboard.rs`、`ui/views/alerts.rs`、`ui/views/overview.rs` | P1 / P2 |
| Shuffle / Tracecat | Playbook 响应链（确认→取证→处置→通知） | `core/respond/playbook.rs` | P5 |
| TheHive / DFIR-IRIS | 案件、证据与处置状态 | `model/case.rs`、`repository/case_repo.rs`、`ui/views/response.rs` | P5 |
| OpenCTI | IOC 集合与实体关系（进程↔文件↔网络↔持久化） | `core/event/enricher.rs`、`core/detect/registry.rs`、UI 关系展示 | P4 / P5 |
| Security Onion / OpenEDR | 总览页健康状态与端侧检测架构 | `core/overview/dashboard.rs`、`core/health/status.rs` | P1 / P2 |

## 5 分层依赖约定

- `ui` → `server` → `core` → `model` / `constants` / `repository` / `platform`
- `infra` 只依赖 `model` / `constants`，被 `repository`、`config`、`app` 使用
- `platform` 只返回 `model` 中的快照与执行结果，不依赖 `ui` / `server`；平台响应只做机制执行，策略与校验在 `core/respond/guard.rs`
- `repository` 直接使用具体类型（`AlertRepo`、`DecisionRepo` 等），不定义窄粒度 trait；单元测试用临时文件 SQLite
- `core` 内部不跨领域直接改状态：`detect` 产出告警事件，`respond` 消费告警，`overview` 只做聚合读

## 6 分阶段计划

| 阶段 | 目标 | 主要改动 | 验收 |
|---|---|---|---|
| **P1 骨架与规则外置** | 结构对齐 dashboard，行为不回归 | 按第 2 节拆模块；常量按域拆；`rules/**` 落地；`detect` 运行时加载外部 YAML 规则；`ui` 按页面拆文件；新增 `docs/integration/rules.md` | `cargo test` 全绿；`--demo --check` 告警数量与级别不回归；macOS / Windows target `cargo check` 通过；`--check` 仍只读 |
| **P2 数据与审计** | 告警、决策、事件可持久化 | `infra/store`（SQLite WAL + migrations）；`repository/*`；`core/audit/chain.rs`；`core/overview/dashboard.rs`；告警重启不丢、导出 JSONL；审计哈希链校验 | 临时库单测；重启后告警/决策一致；哈希链篡改可检出；`audit.log` 轮转不回归 |
| **P3 原生采集与签名** | macOS 摆脱 `ps` / `lsof` 主路径 | `platform/mac/proc.rs`（libproc + sysctl）、`net.rs`（socket→pid）、`signature.rs`（SecCode）、`plist.rs`；`model/code_sig.rs`；白名单按 TeamID / signing_id / cdhash；Windows 实现补镜像身份字段 | 单测覆盖解析；本机真实采集对比 `ps` / `lsof`；无权限时降级与提示；`--check` 输出字段完整 |
| **P4 检测引擎** | 规则可配置、可关联、可查询 | `core/detect/{engine,schema,matcher,condition,registry,dedup,whitelist,score,hunt}.rs`；macOS / Windows 规则 YAML；序列与窗口聚合；`--hunt`；规则热加载与回滚；ATT&CK 标签展示 | 规则单测（命中 / 不命中 / 边界）；热加载失败保留旧版本；`--demo --check` 覆盖勒索、持久化、防御规避、C2 场景 |
| **P5 响应闭环** | 处置可验证、可回滚、可取证 | Decision + Bouncer（TTL 与到期回收）；`guard.rs` 身份校验；取证包与 `model/case.rs`、`case_repo`；Playbook 链；审计哈希链接 Keychain HMAC（macOS）；`ui/views/response.rs` | 处置单测（受保护进程、PID 复用、非法 IP、TTL 到期）；demo / check 不处置；失败原因落审计；取证包可导出 |
| **P6 特权 Agent 与监控增强** | 权限与 UI 分离、持久化监控补齐 | `app/daemon.rs`、`infra/ipc/*`（UDS + peer credential + 命令白名单）；UI 连接 Agent；LaunchDaemon plist 模板；蜜罐随机命名与内容指纹；BTM / cron / ssh / shell rc / sudoers 持久化基线；`docs/operations/deployment.md`、`docs/integration/ipc.md` | IPC 鉴权单测；非授权客户端被拒；UI 断连降级只读；LaunchDaemon 启动/重启演练 |
| **P7 ESF Full** | 实时高保真行为检测 | `platform/mac/esf.rs`（`feature = "esf"`）；`core/event/normalizer.rs` 接入 NOTIFY 事件；批量 rename / write 聚合与快照删除关联规则；可选 AUTH 阻断（默认关闭）；签名、公证与 entitlement 申请材料 | ESF 事件回放测试；无 entitlement 构建自动回退 Full / Lite；授权缺失在健康页可见 |
| **P8a 集群骨架（已完成）** | 打通 Agent / Master / Control / Panel 四角色 | 平铺 `proto/` 契约与 `prost + pbjson` 生成；`src/master/` 内存态骨架：Agent 注册/心跳/告警入库/策略版本/基础总览；`src/agent/` 出站连接骨架：注册/心跳/演示告警/接收策略；`src/controlapi/` 无状态边缘：HTTP/JSON + SSE + 可选 Bearer 鉴权占位；`ui/remote.rs` Panel 远程模式（只配置 Control 地址）；`ransom-guard-demo-cluster` 一键演练；见 [分布式架构设计](distributed.md) | 单元测试覆盖状态机与序列化；`demo-cluster` 启动后通过 Control 查询到 Agent、告警、策略与总览；SSE 能收到增量事件；Panel 仅凭 Control 地址完成连通；`cargo test` 与双平台 `cargo check` 通过 |
| **P8b 集群闭环（已完成）** | 集群状态落库与任务闭环 | Master PostgreSQL 持久化（`master/pg.rs` 最小 wire 客户端 + `master/store.rs` 建表/加载/写穿，支持 trust/cleartext/md5/SCRAM-SHA-256，未配置时内存回退，失败返回 `UNAVAILABLE`）；Agent SQLite outbox（告警/本地审计哈希链/命令结果，`batch_seq`/UUID 幂等补传与 OutboxAck 清理、严重度裁剪、指数退避重连）；策略哈希与 YAML 校验、原子应用、漂移与回滚；Hunt 分发、限时分块回传与结果聚合；命令审批双人复核/自动放行/TTL/nonce/本地护栏；Master 审计哈希链与 Agent 审计归并；Control 新增路由与 SSE 事件、多副本验证；见 [分布式架构设计](distributed.md) | `tests/pg_persistence.rs` 对真实 PostgreSQL 验证重启数据一致与存储失败不伪造成功；`tests/p8b_flow.rs` 覆盖离线补传、策略回滚漂移、Hunt、命令审批/TTL/护栏、审计链与双 Control 副本 SSE；全量 `cargo test` 通过 |
| **P8c 安全与留存（已完成）** | 安全与留存 | 内部 gRPC mTLS（rustls + ring、Agent 证书 CN 绑定 `agent_id`、Control 证书隔离、吊销列表与证书热加载）；Control HTTPS；RBAC 查看/操作/审批/管理分离与 OIDC（RS256/ES256/EdDSA + JWKS/Discovery）主体透传；Master 按天保留清理与审计锚点 `audit_anchor` 持久化续链；`ransom-guard-master pki` 证书签发/吊销 CLI；见 [分布式架构设计](distributed.md) | `tests/p8c_flow.rs` 覆盖无证书/越权/证书不匹配被拒、吊销与轮换、HTTPS+RBAC、OIDC 签名与声明校验、保留清理与锚点续链；`pki` 单测覆盖 CLI 与解析；`tests/pg_persistence.rs` 对真实 PostgreSQL 验证保留清理与锚点重启续链 |
| **P8c 生产化（剩余）** | 可观测性与外部集成 | 指标/日志/Trace、Master PostgreSQL 客户端 TLS、原生时间分区与冷归档、OTLP / Syslog / JSONL 导出、Playbook、SIEM / TheHive / IRIS 对接 | 导出与外部对接联调通过 |

## 7 测试与质量门禁

| 类别 | 要求 |
|---|---|
| 单元测试 | 每个领域文件对应测试：解析（ps / lsof / plist / JSON / YAML）、校验（IP、受保护进程、配置清洗）、规则匹配、决策 TTL、审计哈希链 |
| 集成测试 | `tests/` 下按场景：配置加载与保存、告警持久化、规则热加载回滚、IPC 鉴权、取证包结构 |
| 平台回归 | `cargo test`；`cargo check --target x86_64-pc-windows-msvc`；macOS `cargo check` 与真实 `--check` |
| 安全不变量 | `--demo` / `--check` 不执行任何真实处置；自动处置仅严重告警；受保护进程与非法 IP 必拒；采集失败显式可见 |
| 性能 | 采集每轮 2 秒内完成；文件事件有界队列不积压；SQLite 写入不阻塞 UI（批量/异步落盘） |

## 8 文档同步

- 每次改动同步更新 `docs/overview.md`（现状口径）与 `docs/architecture/macos-edr.md`（目标口径）
- P1 新增 `docs/integration/rules.md`；P6 新增 `docs/integration/ipc.md`、`docs/operations/deployment.md`
- 参考文档统一维护在 `docs/references.md`；索引同步 `docs/README.md`
- 文档风格保持统一：编号章节、表格、路径用反引号、图只用 Mermaid、只写最终口径

## 9 风险与回滚

| 风险 | 控制 |
|---|---|
| 拆分导致行为回归 | P1 只移动代码与重命名，先不改逻辑；保留原告警去重 key 与规则顺序；用 `--demo --check` 输出对比 |
| 采集性能下降 | `libproc` 分批查询并缓存签名结果；ESF 接入后轮询周期放宽；文件事件合并限速 |
| 误杀 / 误封 | 自动处置仅严重且高置信度；执行前校验身份；Decision 带 TTL；`--check` 只读 |
| 数据库损坏 / 磁盘占用 | SQLite WAL + 定期 checkpoint；事件保留策略与容量上限；写失败降级内存并告警 |
| ESF / entitlement 不可用 | feature 隔离，默认构建不依赖 entitlement；降级 Full / Lite 并在健康页说明 |
| 旧配置不兼容 | 配置加载保持向后兼容字段，新增字段 `#[serde(default)]`；清洗非法项并记录 |

## 10 开工顺序

执行顺序按“先集群骨架、再本地深化”调整：

已完成：
1. 建目标目录与 `model/*` 拆分（仅搬移结构 + 保持 re-export，测试全绿）
2. `config/*`、`constants/*`、`core/audit/*` 迁移
3. `core/collect/*`、`core/watch/*`、`platform/**` 拆分
4. `core/detect/*` 规则外置 YAML 运行时加载 + `core/respond/*` 拆分

已完成 P8a 集群骨架：
5. `proto/` 平铺契约 + `build.rs` / `src/domain/` 生成绑定（`prost + pbjson`）
6. `src/master/`：内存态状态机（Agent 注册/心跳、告警幂等入库、策略版本、总览、事件广播）与 gRPC 服务（AgentGateway + ControlService）
7. `src/controlapi/`：无状态 HTTP/JSON + SSE 边缘、可选 Bearer 鉴权占位、错误映射；只代理 Master RPC
8. `src/agent/`：出站连接骨架（注册、心跳、演示告警、接收策略更新）
9. Panel 远程模式（`--mode panel --control URL`，含 `--check` 联调输出与最小 egui 视图）
10. `ransom-guard-demo-cluster` 一键演练与集成测试；运行 `cargo test`、`cargo check`（macOS 与 Windows target）、`--demo --check` 回归记录

已完成 P8b 集群闭环：
11. `src/master/pg.rs` + `src/master/store.rs`：PostgreSQL 最小 wire 客户端与建表/加载/写穿（配置 `--db` / `DATABASE_URL`）
12. `src/agent/outbox.rs`：SQLite outbox（告警、本地审计哈希链、命令结果）与重连补传
13. 策略发布 / 回滚 / 漂移；Hunt 分发与分块聚合；处置命令审批 / TTL / nonce / 本地护栏；Master 审计哈希链与 Agent 审计归并
14. Control 新增漂移、回滚、Hunt、命令、审批、审计 HTTP 路由与 SSE 事件；Panel 远程模式与 `demo-cluster` 展示闭环
15. 测试：`tests/p8b_flow.rs`、`tests/pg_persistence.rs`（真实 PostgreSQL，`TEST_DATABASE_URL`）

已完成 P8c 安全与留存：
16. `src/security/pki.rs` + `src/security/tls.rs`：纯 Rust ECDSA P-256 CA/证书签发与解析、PEM 编解码、PKI CLI；基于 rustls 的异步 TLS/mTLS 流、服务端证书热加载、吊销检查、Tonic gRPC 入站/出站与 Control HTTPS 监听
17. `src/controlapi/auth.rs` + `src/controlapi/oidc.rs`：RBAC（viewer/operator/approver/admin）路由权限映射与主体透传；OIDC RS256/ES256/EdDSA JWT 校验、JWKS 缓存/刷新、Discovery 与角色映射
18. Master 保留策略：`RetentionConfig`、后台周期清理、`GET /api/v1/retention` 与 `POST /api/v1/retention/run`、审计前缀清理与 `audit_anchor` 持久化续链（`master/store.rs::purge_before`）
19. 测试与演练：`tests/p8c_flow.rs`、`pki` 单测、`pg_persistence` 真实 PostgreSQL 保留锚点验证；`ransom-guard-demo-cluster` 升级为 mTLS + HTTPS + RBAC 全链路

之后：
- P8c 生产化剩余：可观测性（指标/日志/Trace）、PostgreSQL wire 客户端 TLS、原生分区与归档、OTLP/SIEM 导出
- 本地活动监视能力：按进程采集 CPU/内存/线程、磁盘读写、网络收发、能耗与 GPU（权限受限项显式标注），并接入异常检测联动
- P1 剩余 `ui/*` 页面拆分并入远程面板视图；P6 本地 daemon/IPC 作为 Agent 端底座
- P2–P5、P7 按依赖推进（本地存储/审计、原生采集、检测引擎、响应闭环、ESF）

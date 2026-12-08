# 分布式 Agent / Master / Control 架构设计

多端点 EDR 的目标架构：Agent 端侧自治，Master 集中状态与调度，Control 作为无状态边缘供面板访问；当前单机实现见 [概览](../overview.md)，工程分层见 [工程改造计划](implementation-plan.md)

## 1 角色与职责边界

| 角色 | 职责 | 持有状态 | 不负责 |
|---|---|---|---|
| **Agent**（原 Slave 角色） | 端侧采集、检测、本地处置、文件监控/蜜罐、离线缓存；向 Master 注册、心跳、上报告警/遥测；执行 Master 下发的策略、规则、Hunt、处置命令 | 本地配置、规则、白名单、审计日志、SQLite outbox、证书/密钥 | 不做跨端聚合、不接受面板直连、不暴露入站端口 |
| **Master** | 唯一状态中心与调度核心：Agent 注册与在线状态、策略/规则/IOC 版本管理与下发、告警/事件汇聚与去重、风险与总览聚合、Hunt 调度、处置命令审批/下发/过期、审计与案件 | 权威数据库（Agent、策略、告警、命令、Hunt、审计等）与内存索引 | 不托管静态资源、不直接服务面板 HTTP/SSE、不直接执行端侧处置 |
| **Control**（`controlapi` 边缘） | 无状态边缘网关：面向上层提供 HTTP/JSON、SSE、静态资源；一元接口代理到 Master RPC；把 Master 的 server-stream 转成 SSE；边缘鉴权 | 无领域状态、不访问 Master 数据库、不缓存业务真相 | 不做领域计算、不直连 Agent、不保存任务/告警状态 |
| **Panel**（egui / CLI） | 展示总览、Agent、告警、策略、Hunt、处置、审计；发起操作并接收实时流 | 仅本地 UI 状态/草稿 | 不直连 Master 或 Agent，只配置 Control 地址 |

核心约束：

- **面板只访问 Control**：Panel 只认 `--control http://host:port` 与访问凭证，不感知 Master / Agent / 数据库
- **Agent 本地自治**：Master 或 Control 不可用时，本地采集、检测、规则与自动处置继续运行，告警进入 outbox 待恢复后补传
- **Master 单一事实来源**：策略版本、告警状态、命令状态、Hunt 结果只在 Master 决策与落库；Control 不另算一套字段
- **单向出站**：Agent 主动向 Master 建立连接；Agent 不开放监听端口，适配 NAT / 防火墙

## 2 总体拓扑

```mermaid
flowchart LR
  subgraph EP["端点"]
    A1["Agent 1<br/>采集/检测/本地处置 + outbox"]
    A2["Agent N<br/>..."]
  end

  subgraph CORE["中心"]
    M["Master<br/>fleet / policy / telemetry<br/>hunt / command / audit + DB"]
    C1["Control 1<br/>HTTP/JSON + SSE + 静态资源"]
    C2["Control 2<br/>无状态副本"]
  end

  P["Panel（egui / CLI）<br/>--control 地址"]

  A1 -- "mTLS gRPC 长连接（出站发起）" --> M
  A2 -- "mTLS gRPC 长连接（出站发起）" --> M
  C1 -- "内部 gRPC 一元 + 服务端流" --> M
  C2 -- "内部 gRPC 一元 + 服务端流" --> M
  P -- "HTTP/JSON + SSE" --> C1
  P -. "负载均衡" .-> C2
```

## 3 通信与协议

### 3.1 通道

| 链路 | 推荐协议 | 模式 | 说明 |
|---|---|---|---|
| Agent ↔ Master | gRPC over HTTP/2 + mTLS | Agent 发起双向流：注册、心跳、告警/遥测批次、命令结果、策略状态；Master 在流上推送策略更新、Hunt、处置命令 | 出站连接，天然穿透 NAT；断线指数退避 + 抖动重连 |
| Control ↔ Master | 内部 gRPC + mTLS / 服务令牌 | 一元 RPC 用于查询与命令；服务端流用于总览、告警、Agent 状态、命令/Hunt 进度 | Control 只做转发与 SSE 封帧，不写库、不拼状态 |
| Panel ↔ Control | HTTP/JSON + SSE | 一元 REST 查询/提交；`/api/v1/stream` 推送增量更新 | JSON 遵循 protojson/pbjson（lowerCamelCase，int64 序列化为字符串）；SSE 事件带类型，断线重连由 P8b 增加游标续传 |
| CLI / 自动化 ↔ Control | 同 Panel | 同 HTTP API | CLI 不直连 Master |

### 3.2 契约与代码生成

- `proto/` 平铺维护契约（如 `common.proto`、`agent.proto`、`control.proto`），单一 `ransomguard.api` 包，枚举只在 proto 定义一次；风格对齐 billing / access-control：按「枚举 → 消息 → 服务」分段、模块小标题分隔、枚举值带枚举名前缀并以 `_UNSPECIFIED = 0` 开头、字段与 RPC 注释中英双语（`// 中文 | [EN] English`）
- 使用 `prost` 生成 Rust 类型 + `pbjson` 生成 JSON 序列化，使 Master / Control / Agent / Panel 复用同一套请求/响应结构与枚举，禁止在业务代码重复定义枚举与 DTO；HTTP/SSE JSON 也直接使用 pbjson 结构（字段 lowerCamelCase，int64 序列化为字符串）
- 兼容性规则：字段只增不删，新增枚举值需客户端容忍未知值，保留字段编号；契约变更同步 `docs/integration/` 文档

### 3.3 Control HTTP 面

| 路由 | 方法 | 转发 Master RPC / 说明 |
|---|---|---|
| `/api/v1/agents`、`/api/v1/agents/{id}` | GET | 列表 / 详情（在线、版本、标签、策略版本、最近心跳） |
| `/api/v1/alerts`、`/api/v1/alerts/{id}/ack` | GET / POST | 告警查询与确认 |
| `/api/v1/policies`、`/api/v1/policies/{id}/publish`、`/api/v1/policies/rollback` | GET / POST | 策略与规则版本发布/回滚 |
| `/api/v1/hunts`、`/api/v1/hunts/{id}` | GET / POST | 创建 Hunt、查看进度与结果 |
| `/api/v1/commands`、`/api/v1/commands/{id}/approve` | GET / POST | 处置命令列表、提交、审批（高风险命令） |
| `/api/v1/decisions`、`/api/v1/decisions/{id}/revoke` | GET / POST | 封禁决策与撤销 |
| `/api/v1/overview` | GET | 总览聚合（Agent 在线率、告警统计、风险趋势） |
| `/api/v1/stream` | GET | SSE：`overview`、`alerts`、`agents`、`hunts`、`commands` 等流 |
| `/api/v1/healthz` | GET | Control 自身与 Master 连通性 |

- 静态控制台（如后续 Web 版本）由 Control 内嵌托管，前端路由回退 `index.html`
- 未在契约中声明的路径返回标准 404；错误统一 `{"error": "..."}` 并映射状态码（400/401/403/404/412/500）

## 4 关键流程

### 4.1 注册与心跳

1. 首次启动 `--mode agent --master host:19090 --enroll-token <token>`：Agent 使用一次性注册令牌换取 `agent_id` 与客户端证书/密钥（写入 macOS Keychain / Windows DPAPI 保护的凭据存储）
2. Agent 建立 mTLS 长连接并发送 `Register`（主机名、OS、架构、版本、标签）与周期心跳（默认 5 秒，可配）
3. Master 记录 `last_seen`、在线状态与版本；超过阈值标记离线并触发面板状态更新
4. 证书到期前轮换；吊销后的 Agent 连接被拒绝

### 4.2 告警与遥测上报

1. Agent 本地检测产生告警，立即记录本地告警与审计；满足策略的严重告警可先本地自动处置（不等待 Master）
2. 告警/事件进入本地 SQLite outbox，批量上行（带 `agent_id`、`alert_uuid`、`batch_seq`）
3. Master 幂等入库（`agent_id + alert_uuid` 去重），更新风险与聚合，向 Control 流推送增量
4. Control 将 Master 服务端流转为 SSE 帧推给 Panel；Panel 断线重连按游标续传
5. 遥测策略：常规只上报告警、审计、心跳与摘要计数；完整进程/连接快照仅在 Hunt 或显式请求时上传，避免每 2 秒全量快照压垮中心

### 4.3 策略与规则下发

1. 管理端通过 Control 提交策略/规则 YAML（复用 `core/detect/schema` 同源校验），Master 生成版本号与内容哈希并落库
2. Master 通过 Agent 长连接推送 `PolicyUpdated`（版本、哈希、下载地址或内联包）
3. Agent 校验签名/哈希后原子替换本地规则与配置，加载失败保留旧版本并上报错误
4. Agent 回报 `applied_policy_version`；Master 汇总漂移（未生效/失败 Agent 列表）供面板展示，支持一键回滚上一版本

### 4.4 Hunt / 分布式查询

1. Panel 创建 Hunt（选择器：全部/标签/指定 Agent；查询或规则集）
2. Master 记录任务并通过长连接向目标 Agent 下发 `RunHunt`（带任务 ID 与过期时间）
3. Agent 在本地执行且限制资源/超时，分块回传结果
4. Master 汇总进度与结果，Control 以 SSE 推送进度，Panel 查看/导出结果

### 4.5 处置命令与审批

1. Panel 提交命令（如结束进程、封禁 IP、请求取证包）；Control 通过 Master 校验权限
2. 高风险命令进入 `pending_approval`，需另一操作员审批或按策略自动放行；生成 `command_id`、TTL 与审计记录
3. Master 下发给目标 Agent；Agent 去重后再次经过本地护栏（`ensure_killable`、镜像/`audit_token`/`cdhash` 校验、受保护进程拒绝）
4. Agent 回传执行结果/失败原因；Master 更新命令状态并写审计，Panel 通过 SSE 收到结果
5. 过期命令自动失效，不补发；离线 Agent 收到的命令均带过期时间与一次性 nonce

## 5 Agent 端设计

复用现有 `core/*`、`platform/*`、`config/` 作为本地引擎；新增 `src/agent/`：

| 模块 | 职责 |
|---|---|
| `run.rs` | Agent 进程生命周期、信号处理、角色装配；默认无界面 |
| `enroll.rs` | 一次性令牌注册、证书/密钥申请与轮换、凭据安全存储 |
| `uplink.rs` | mTLS 长连接、心跳、重连退避、消息编解码、流控 |
| `outbox.rs` | SQLite 本地队列：告警、审计、命令结果；有界磁盘占用、批量发送、幂等重放 |
| `policy_sync.rs` | 策略/规则包校验、原子应用、版本回报与失败回滚 |
| `hunt.rs` | 执行 Hunt 查询、分块回传、超时与资源限制 |
| `commands.rs` | 接收并执行 Master 命令、去重、TTL 校验、调用 `core/respond` 与平台响应、结果回传 |

- 本地模式仍保留 `--check` / `--demo` / `--watchdog`；Agent 模式默认不启动 egui
- 离线行为：本地检测、监控、蜜罐、自动处置按最后一次有效策略运行；outbox 达上限按严重度丢弃低价值事件并告警
- 本地审计仍保留哈希链，补传后 Master 侧归并审计

## 6 Master 设计

建议先以 PostgreSQL 为主存储；高吞吐原始事件后续可外挂 ClickHouse/对象存储，Master 只保留摘要与索引

| 模块 | 职责 |
|---|---|
| `service/agent_gateway.rs` | Agent 双向流连接管理、注册、心跳、批次入库、命令/策略推送 |
| `service/control_service.rs` | 供 Control 调用的一元 RPC 与 watch 服务端流 |
| `fleet/` | Agent 注册表、在线探测、标签选择器、分组 |
| `policy/` | 策略与规则版本、IOC 包、发布/回滚、滚动状态 |
| `telemetry/` | 告警幂等入库、去重聚合、事件保留策略、风险汇总 |
| `hunt/` | Hunt 任务创建、目标分发、进度与结果聚合 |
| `command/` | 命令状态机（pending/sent/running/succeeded/failed/expired）、审批、TTL |
| `overview/` | 总览统计与趋势（供 Control 查询/流式订阅） |
| `audit/` | 操作与命令审计、哈希链 |
| `store/` | 连接池、迁移、Repository（Agent/Alert/Policy/Hunt/Command/Audit） |

核心表（最小集）：

| 表 | 关键字段 |
|---|---|
| `agents` | `agent_id`、`hostname`、`os`、`arch`、`version`、`labels`、`status`、`last_seen`、`policy_version` |
| `policy_versions` | `version`、`hash`、`bundle`、`status`、`created_by`、`created_at` |
| `alerts` | `alert_uuid`、`agent_id`、`severity`、`category`、`title`、`detail`、`status`、`occurred_at`、`auto_action` |
| `commands` | `command_id`、`agent_id`/选择器、`kind`、`params`、`status`、`requested_by`、`approved_by`、`expires_at`、`result` |
| `hunts` / `hunt_results` | 任务定义、选择器、状态、结果分块 |
| `audit_log` | 操作者、动作、目标、时间、前一条哈希 |

- Master 不提供面向浏览器的路由与静态资源；面板请求只通过 Control 进入 `control_service`
- 幂等：告警/命令结果按 UUID 去重；命令状态迁移带版本号，重复回执不覆盖终态
- 保留策略：告警与审计可配置保留期；事件摘要按天清理；过期 Hunt 结果归档/删除

## 7 Control 设计

`src/controlapi/` 集中边缘逻辑，不混入 Master 领域代码：

| 模块 | 职责 |
|---|---|
| `http.rs` / `routes.rs` | 监听 HTTP、路由表、静态资源与前端回退 |
| `proxy.rs` | 创建到 Master 的 gRPC 客户端，把一元请求映射为对应 RPC |
| `sse.rs` | 把 Master 服务端流转换为 `text/event-stream` 帧，处理心跳、游标与断线 |
| `auth.rs` | 面板鉴权（Bearer Token / 会话 / OIDC 可插拔）与权限声明，透传操作者身份 |
| `errors.rs` | RPC 错误 → HTTP 状态码与统一错误体 |

- 无状态、可水平扩展：多个 Control 副本同时连同一个 Master；SSE 由单个副本持有上游流，不依赖共享缓存
- 严格区分“传输”与“领域”：Control 只封帧与转发，所有聚合、过滤与字段计算在 Master，避免面板/Control 各算一套
- 默认仅监听内网/本机，建议置于 HTTPS 反向代理后；`/api/v1/healthz` 报告 Master 连通状态

## 8 Panel 设计

- 保留 egui 桌面面板，新增远程模式：`ransom-guard --mode panel --control https://control:8284 --token ...`
- 视图：集群总览、Agent 列表/详情（在线状态、策略版本、最近告警、进程树查看）、告警时间线、策略/规则版本与漂移、Hunt 与结果、处置命令与审批、审计/案件、系统健康
- 面板只调用 Control HTTP/JSON + SSE；断线显示“数据已过期/重连中”，不静默使用旧数据执行操作
- 单机用户继续使用 Standalone 模式（本地核心 + 本地 UI）；CLI 复用 Control HTTP API，不直连 Master

## 9 运行模式与工程结构

### 9.1 运行模式

| 模式 | 入口 | 说明 |
|---|---|---|
| Standalone | `ransom-guard`（默认） | 当前单机桌面模式：本地采集/检测/处置 + egui，不经网络 |
| Agent | `ransom-guard-agent --master host:19090 --enroll-token ...` | 端侧守护进程，无界面，本地引擎 + uplink/outbox |
| Master | `ransom-guard-master --listen 0.0.0.0:19090 --db ...` | 状态中心，只暴露 gRPC 服务（Agent / Control） |
| Control | `ransom-guard-control --master 127.0.0.1:19090 --listen 0.0.0.0:8284` | 无状态 HTTP/SSE 边缘 |
| Panel | `ransom-guard --mode panel --control ...` | 远程面板，只访问 Control |
| All-in-one（开发/演示） | `ransom-guard --mode demo-cluster`（后续） | 单进程内嵌 Master + Control + 模拟 Agent，便于本地联调 |

### 9.2 目标工程结构（在被 P8 激活后）

```text
proto/                            # 平铺契约：common.proto / agent.proto / control.proto
src/
├── bin/
│   ├── ransom-guard.rs           # Standalone / Panel（P8a 暂由 src/main.rs 承担）
│   ├── ransom-guard-agent.rs
│   ├── ransom-guard-master.rs
│   ├── ransom-guard-control.rs
│   └── ransom-guard-demo-cluster.rs # 一键演练
├── lib.rs                        # 共享库入口（各 bin 复用）
├── app/
│   └── modes/                    # standalone / panel / agent / master / control
├── agent/                        # enroll / uplink / outbox / policy_sync / hunt / commands
├── master/                       # service / fleet / policy / telemetry / hunt / command / overview / audit / store
├── controlapi/                   # http / routes / proxy / sse / auth / errors
├── protocol/                     # prost + pbjson 生成绑定（与 proto 同源）
├── core/                         # 当前 core/{collect,event,detect,respond,watch,audit,util}
├── platform/                     # 现有平台实现
├── model/、config/、constants/    # 现有模型、配置、常量
└── ui/                           # egui（Standalone + Panel）
rules/                            # 外置规则 YAML（Agent 本地与 Master 发布共用 schema）
docs/
```

- 初期保持单 Cargo 包多 bin + feature 隔离（`panel` 可选依赖 eframe/egui，agent/master/control 不打包 GUI）；若后续镜像/发布需要进一步瘦身再拆 workspace crate
- `protocol/` 与 `model/` 的边界：跨进程契约一律用 proto 生成类型；本地瞬态实体（进程快照等）保留 Rust 模型，不重复定义网络枚举

## 10 安全与护栏

| 项 | 设计 |
|---|---|
| Agent 身份 | P8c 已实现：`ransom-guard-master pki` 签发 ECDSA P-256 证书；mTLS 双向校验，Agent 证书 CN 必须等于 `agent_id`，Control 证书 CN 为 `control:<name>`；`--tls-revoked` 序列号列表实时吊销，签发新证书并吊销旧证书实现轮换，服务端证书文件变更热加载 |
| 凭据存储 | 当前证书/私钥文件由 `pki` 以 0600 权限写入磁盘，部署时放入受保护目录；Keychain / DPAPI 托管列为后续增强 |
| Control 鉴权 | P8c 已实现：静态多主体 Token + OIDC（RS256 / ES256 / EdDSA、JWKS 缓存、Discovery）可插拔；边缘校验后以认证主体覆盖 body actor 并透传，Master 记录真实操作者；`--token` 兼容旧模式 |
| 权限分级 | 查看 / 操作 / 审批 / 管理分离（`viewer` / `operator` / `approver` / `admin`）；高风险处置命令需双人审批或策略显式放行；保留清理需 `admin` |
| 命令防误杀 | Master 只做策略与调度；Agent 执行前强制本地护栏：受保护进程、身份校验、TTL、nonce、幂等去重 |
| 规则与策略包 | Master 发布带版本号与哈希（可扩展签名）；Agent 校验后应用，失败回滚，不支持下发可执行代码 |
| 网络暴露面 | Agent 零入站端口；Master 只监听内部 gRPC；Control 置于 TLS 反代后；默认拒绝未声明路由 |
| 审计 | Agent 本地审计 + Master 集中审计哈希链；命令、策略发布、审批、告警确认全部留痕 |

## 11 失败与降级

| 故障 | 行为 |
|---|---|
| Master 不可用 | Agent 本地防护继续，告警/审计进入 outbox 有界缓存，指数退避重连；策略保持最后有效版本；Panel 显示中心不可用 |
| Control 不可用 | Agent 与 Master 不受影响；多副本时负载均衡切到其他副本；单副本时 Panel 提示失联，CLI 可用直连地址重试 |
| Agent 离线/失联 | Master 心跳超时标记离线；已排队命令到期失效不补发；Panel 显示 `last_seen` 与离线态 |
| 网络分区恢复 | Agent 按 `batch_seq`/UUID 幂等补传；Master 去重后返回确认，避免重复告警与重复处置 |
| Master 存储异常 | 写入失败返回明确 gRPC 错误，Agent 保留 outbox 重试；不伪造成功回执 |

## 12 对现有演进计划的影响

| 阶段 | 调整 |
|---|---|
| P5 响应闭环 | 本地 `core/respond` 继续完善 Decision/Bouncer/取证；命令执行接口同时服务于本地自动处置与后续远程命令 |
| P6 特权 Agent 与监控增强 | 本地 `--daemon` + IPC + UI 分离作为 Agent 端底座；`main` 演进为 `src/bin/*` + `app/modes/*` |
| P8a 集群骨架（已完成） | 平铺 `proto/` 契约与生成；Master 内存态骨架（Agent 注册/心跳、告警幂等入库、策略版本、基础总览、事件广播）；Control（HTTP/JSON + SSE 代理、可选 Bearer 鉴权占位）；Agent 出站连接骨架（注册/心跳/演示告警/策略接收）；Panel 远程模式连通；`ransom-guard-demo-cluster` 一键演练 |
| P8b 集群闭环（已完成） | Master PostgreSQL 持久化（内置最小 wire 客户端，支持 trust / cleartext / md5 / SCRAM-SHA-256，未配置 `--db` / `DATABASE_URL` 时回退内存态；启动建表加载、写穿落库、失败返回 `UNAVAILABLE` 不改内存）；Agent SQLite outbox（告警 / 本地审计哈希链 / 命令结果，按 `batch_seq` / UUID 幂等补传，OutboxAck 清理，按严重度裁剪）与指数退避重连；策略发布 / 回滚 / 漂移（哈希与 YAML 校验、原子替换、失败保留旧版本并回报原因）；Hunt 任务分发、限时分块回传与聚合；处置命令审批（双人复核）/ 自动放行 / TTL 过期 / nonce / 本地护栏 / 审计哈希链；`agent_audits` 补传归并审计；Control 新增漂移、回滚、Hunt、命令、审批、审计 HTTP 路由与 SSE 事件；多 Control 副本与远程面板展示 |
| P8c 安全与留存（已完成） | 内部 gRPC mTLS（rustls + ring 异步传输层，证书 CN 绑定 Agent/Control、吊销列表、服务端证书热加载）、Control HTTPS 监听、RBAC（查看/操作/审批/管理）与 OIDC JWT/JWKS/Discovery、主体透传审计、Master 按天保留清理（告警/终态命令/已结束 Hunt 与结果/审计前缀）与审计锚点 `audit_anchor` 持久化续链；Control 新增 `GET /api/v1/retention`、`POST /api/v1/retention/run`；`tests/p8c_flow.rs` 与 `pki` 单测覆盖 |
| P8c 生产化（剩余） | 可观测性（指标/日志/Trace）、Master PostgreSQL wire 客户端 TLS、原生时间分区与冷归档、可选 ClickHouse/OTLP/SIEM 导出与 Playbook 对接 |

## 13 待确认的关键选型

| 选型 | 推荐 | 备选 | 影响 |
|---|---|---|---|
| 内部通信 | gRPC（tonic）+ proto + pbjson | 纯 HTTP/JSON 轮询 | gRPC 双向流实时性好、契约统一；纯 HTTP 更易调试但实时命令与流式状态弱 |
| Master 存储 | PostgreSQL | SQLite（单机小规模） | Postgres 适合多 Control/高并发与分区保留；SQLite 仅开发或极小规模 |
| 打包形态 | 单 Cargo 包多 bin + feature 隔离 | Cargo workspace 多 crate | 单包迁移成本低；workspace 镜像更小、依赖隔离更彻底 |
| 面板形态 | 先做 egui 远程模式，API 兼容后续 Web | 直接 Web 控制台 | egui 复用现有界面；API 设计为通用 HTTP/SSE，Web 可后续接入 |
| 角色命名 | 对外统一叫 Agent（Slave 为内部历史语义） | 保留 Slave 命名 | Agent 更符合 EDR 语义，避免与压测领域混淆 |

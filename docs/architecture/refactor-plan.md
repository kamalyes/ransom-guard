# Ransom Guard 结构重构计划

> 目标：让代码按「职责分层 → 业务域 → 文件」三级组织，任何一个功能都能在 10 秒内找到落点；
> 每一步都可独立提交、独立回滚，检测能力与界面行为不变（单元测试 + 勒索演练 + 有毒环境评测 + 截图巡检兜底）。

## 1. 现状问题（2026-12-23 盘点）

| # | 问题 | 证据 | 影响 |
|---|------|------|------|
| P1 | **界面单文件巨石** | `src/ui.rs` 16 762 行，17 个页面、全部弹窗、动画、布局测试都在一个文件 | 改一个按钮要在 1.6 万行里找；同类组件重复实现（已发现两套按钮 / 胶囊 / 页标题 / 卡片） |
| P2 | **入口函数巨石** | `src/main.rs` 2 161 行，其中 `main()` 约 1 200 行，混着 CLI 解析、20 个子命令、守护循环、线程启动 | 新增一个子命令要改 `main()`；守护进程启动顺序难以推理 |
| P3 | **`core/` 平铺 34 个文件** | 检测、处置、情报、授权、更新、通知、取证、补丁、存储全部平级 | 看不出哪些是检测引擎、哪些是外围服务；依赖方向混乱 |
| P4 | **全局状态上帝对象** | `model::Shared` 84 个字段放在一把 `Mutex` 里，全仓 297 处 `shared.lock()`、96 处传 `Arc<Mutex<Shared>>` | 任何模块都能改任何状态；UI 每帧持锁读数据，与检测线程互相抢锁；无法单测某个子系统 |
| P5 | **平台代码散落在业务层** | `core/` 下 20 个文件共 74 处 `cfg(target_os/windows)`；`esf.rs`、`esf_native.rs`、`etw.rs` 在 `core/` 而不在 `platform/` | 业务逻辑里夹 OS 分支，Windows 交叉编译常常因为业务改动而挂 |
| P6 | **单 crate 编译** | 9.6 万行全在一个 crate，任何改动都要整体重编；集群（agent / master / tunnel / remote，约 1.6 万行）和终端防护强耦合 | 增量编译慢；只用单机防护也要编译整套集群和远控 |
| P7 | **命名与落点不一致** | `app/` 只有 58 行参数解析；`model/` 和 `core/` 里同名模块成对出现（`vault`、`family`、`keystream`…）；`constants/` 与各模块内常量并存 | 新人不知道该放哪；同一概念两处维护 |

## 2. 目标结构

先在**单 crate 内**按目标目录重排（低风险、可逐步提交），稳定后再拆 workspace（第 6 阶段）。

### 2.1 分层与依赖规则

| 层 | 目录 | 职责 | 可以依赖 | 禁止 |
|----|------|------|----------|------|
| 入口 | `main.rs`、`bin/` | 解析参数，交给 `app` | `app` | 写任何业务 |
| 编排 | `app/` | 子命令、守护进程启动顺序、线程编排 | 以下全部 | 判定逻辑、界面绘制 |
| 界面 | `ui/` | 窗口、页面、组件 | `engine`、`services`、`domain` | 直接调系统 API（走 `platform`）；跨页面互相调用 |
| 集群 | `cluster/` | agent、master、控制台 API、隧道、远控 | `engine`、`services`、`domain`、`platform` | 依赖 `ui` |
| 服务 | `services/` | 授权、更新、通知、存储等外围能力 | `domain`、`platform` | 依赖 `engine` 的内部模块 |
| 引擎 | `engine/` | 采集 → 判定 → 处置 → 查杀 → 恢复 | `domain`、`platform` 的 trait | `cfg(target_os)` 分支；依赖 `ui` / `cluster` |
| 平台 | `platform/` | 所有 macOS / Windows 专属代码 | `domain` | 依赖 `engine` |
| 领域 | `domain/` | 纯类型、常量、协议结构 | 只能用 std / serde | IO、线程、锁 |

依赖方向只能自上而下；第 6 阶段拆 crate 后由编译器强制。

### 2.2 文件级目录与来源

> 右侧注释是「来源 · 现在行数」。没写来源的是新建文件。超过 1 500 行的文件都标注了拆分方式。

```
src/
├── main.rs                          # ≤ 80 行：Args::parse() → app::cli::dispatch() 或 app::daemon::run()   ← main.rs · 2161
├── lib.rs                           # 只声明顶层模块
│
├── app/                             # ───────────── 编排层 ✅ ─────────────
│   ├── mod.rs                       # main_entry()：角色 → 授权/升级/审计 → Flags → 启动准备 → 子命令链 → 后台线程 → 界面
│   ├── args.rs                      # flag_value / arg_or_env
│   ├── flags.rs                     # Flags：全部命令行开关一次解析
│   ├── prelude.rs                   # 应用层公共导入
│   ├── roles.rs                     # --mode panel / agent / tunnel-edge
│   ├── instance.rs                  # 单实例锁
│   ├── daemon/
│   │   ├── mod.rs                   # run_foreground：守护常驻或打开界面
│   │   ├── bootstrap.rs             # 单实例锁、共享状态、体验期、演示数据、恢复封禁决策
│   │   ├── spawn.rs                 # 后台线程：采集检测、规则热加载、文件监控、ESF / minifilter / ETW、情报与病毒库更新
│   │   └── watchdog.rs              # --watchdog
│   └── cli/                         # 每组命令一个文件，统一签名 fn cmd_xxx(&Ctx) -> AppResult<Flow>
│       ├── mod.rs                   # 规则加载警告、read_only_settings
│       ├── scan.rs                  # --scan
│       ├── memory.rs                # --scan-memory --keystream
│       ├── recovery.rs              # --rescue-inspect / -decrypt / -scan / -indicators
│       ├── evidence.rs              # --seal-evidence --verify-seal --verify-audit
│       ├── audit.rs                 # --security-audit --dll-hijack --backup-check
│       ├── check.rs                 # --check --activity --sandbox
│       ├── family_id.rs             # --family
│       ├── licensing.rs             # --gen-license --license-keygen --machine-code …
│       ├── threat_intel.rs          # --sync-intel --intel-check --hunt --collect
│       ├── patching.rs              # --patch-scan --patch-install
│       ├── esf_diag.rs              # --esf-status --esf-native
│       ├── cleanup.rs               # --remediate
│       ├── report.rs                # --canary-report
│       ├── upgrade.rs               # --check-update
│       └── output.rs                # 命令行输出工具
│                                    # 文件名避开 engine 里的同名模块（update、memscan、license…），否则会遮住它们
│
├── domain/                          # ───────────── 领域层（纯类型）─────────────
│   ├── mod.rs
│   ├── alert.rs  severity.rs  risk.rs  decision.rs  event.rs                    ← model/ 同名
│   ├── process.rs  connection.rs  service.rs  activity.rs  snapshot.rs           ← model/ 同名
│   ├── behavior.rs  flow.rs  canary.rs  check.rs  sysaudit.rs  dllhijack.rs     ← model/ 同名
│   ├── rescue.rs  recover.rs  keys.rs  keystream.rs  family.rs  vault.rs  backup.rs ← model/ 同名
│   ├── virus_db.rs  code_sig.rs  patch.rs                                       ← model/ 同名
│   ├── settings.rs                  # 设置结构 + 校验（sanitize 规则）                     ← model/settings.rs + config/sanitize.rs
│   ├── protocol.rs                  # agent ↔ master 报文结构                              ← protocol/mod.rs
│   └── constants/                   # canary、extensions、limits、network、paths、protected、severities、storage ← constants/
│
├── platform/                        # ───────────── 平台层 ─────────────
│   ├── mod.rs                       # 对上只暴露 trait + current()：
│   │                                #   ProcessControl（冻结/恢复/结束/写入句柄定位）、FileEvents（文件事件源）、
│   │                                #   VolumeSnapshot（快照/克隆/VSS）、NetBlock（出站封禁）、Posture（体检项）、Autostart
│   ├── autostart.rs                                                              ← platform/autostart.rs
│   ├── other.rs                     # 不支持的平台：全部返回 Unsupported                 ← platform/other.rs
│   ├── mac/
│   │   ├── mod.rs  proc.rs  net.rs  fs.rs  plist.rs  posture.rs  patches.rs  signature.rs  response.rs  activity.rs ← 原位
│   │   ├── esf/
│   │   │   ├── mod.rs               # ESF 事件源，实现 FileEvents                        ← platform/mac/esf.rs
│   │   │   ├── client.rs            # helper 进程通信与事件解析                          ← core/esf.rs · 1860（按 解析/会话/响应 拆三个文件）
│   │   │   ├── native.rs                                                         ← core/esf_native.rs · 795
│   │   │   └── response.rs          # AUTH 事件拦截
│   │   └── snapshot.rs              # tmutil APFS 快照 + clonefile 克隆                  ← core/respond/snapshot.rs、clonevault.rs 的 mac 部分
│   └── win/
│       ├── mod.rs  process.rs  collect.rs  posture.rs  patches.rs  persist.rs  response.rs  minifilter.rs ← 原位
│       ├── etw.rs                   # ETW 事件源，实现 FileEvents                        ← core/etw.rs · 427
│       └── vss.rs                   # 卷影副本                                           ← core/respond/snapshot.rs 的 win 部分
│
├── engine/                          # ───────────── 防护引擎 ─────────────
│   ├── mod.rs                       # EngineHandle：各子系统句柄的集合（替代 Arc<Mutex<Shared>> 传参）
│   ├── sensors/                     # 采集：只产出事件，不做判定
│   │   ├── watch/                   # manager、canary、burst、filters、benign、persistence、behavior_feed ← core/watch/
│   │   ├── collect/                 # snapshot、service、offline、demo                    ← core/collect/
│   │   └── sysaudit.rs                                                           ← core/sysaudit.rs
│   ├── detect/                      # 判定：事件 → 风险结论
│   │   ├── mod.rs  engine.rs  registry.rs  schema.rs  scenario.rs                ← core/detect/ 同名
│   │   ├── ransom/
│   │   │   ├── mod.rs               # 勒索行为判定主流程                                 ← detect/ransom_behavior.rs · 1250
│   │   │   ├── attribution.rs       # 写入者归因                                         ← core/attribution.rs · 1075
│   │   │   └── file_probe.rs        # 熵 / 文件头探测                                    ← detect/file_probe.rs
│   │   ├── rules/                   # activity、command、network、persistence、process、signature ← detect/rules_*.rs
│   │   ├── posture.rs  posture_policy.rs  signature_policy.rs                    ← detect/ 同名
│   │   ├── behavior.rs  correlate.rs  hunt.rs                                    ← core/ 同名
│   │   ├── family.rs                # 家族识别                                           ← core/family.rs
│   │   └── dllhijack.rs                                                          ← core/dllhijack.rs · 1036
│   ├── respond/                     # 处置：结论 → 动作
│   │   ├── mod.rs  policy.rs  executor.rs                                        ← core/respond/ 同名
│   │   ├── contain.rs               # 冻结 / 结束 / 封禁编排                             ← respond/contain.rs · 1163
│   │   ├── rollback.rs  file_guard.rs  guard.rs  bouncer.rs                      ← core/respond/ 同名
│   │   ├── clonevault.rs            # 平台无关部分；克隆实现在 platform                  ← core/respond/clonevault.rs
│   │   └── remediate.rs             # 隔离区 / 修复计划                                  ← core/remediate.rs
│   ├── scan/                        # 查杀
│   │   ├── mod.rs                   # 扫描调度、并行、缓存                               ← core/scan.rs · 1437（拆出 signatures.rs 特征表）
│   │   ├── signatures.rs            # 内置特征与匹配
│   │   ├── virusdb.rs  intel_scan.rs  keyscan.rs  sandbox.rs                     ← core/ 同名
│   │   └── memscan.rs                                                            ← core/memscan.rs
│   ├── recovery/                    # 恢复与取证
│   │   ├── rescue/                  # chacha、decrypt、footer、indicators、keys、seal    ← core/rescue/
│   │   ├── cryptorecover/           # 拆成 mod.rs（流程）+ ciphers.rs + heuristics.rs  ← core/cryptorecover.rs · 1953
│   │   ├── keystream.rs  backup.rs  vault.rs  forensics.rs                       ← core/ 同名
│   └── state/                       # 运行态存储（第 4 阶段替代 Shared）
│       ├── snapshots.rs             # 进程 / 连接 / 服务快照：ArcSwap，UI 无锁读
│       ├── alerts.rs                # 告警与处置记录：有界队列 + 订阅
│       ├── config.rs                # Settings / 病毒库 / 情报：RwLock，单一写入口负责落盘
│       └── legacy.rs                # 迁移期的 Shared 兼容层，迁完删除                   ← model/shared.rs · 555
│
├── services/                        # ───────────── 外围服务 ─────────────
│   ├── license.rs  trial.rs                                                      ← core/ 同名
│   ├── update.rs                    # 拆成 update/{check,download,apply}.rs              ← core/update.rs · 1568
│   ├── intel/                       # 情报源：拆成 feeds.rs / ioc.rs / sync.rs           ← core/intel.rs · 2396
│   ├── notify.rs  patch.rs  plugin.rs  offline.rs  selfprotect.rs  http.rs       ← core/ 同名
│   ├── store.rs                     # SQLite 持久化                                      ← core/store.rs
│   ├── audit/                       # export、log                                         ← core/audit/
│   └── config/                      # load、save、paths（sanitize 移到 domain/settings） ← config/
│
├── cluster/                         # ───────────── 集群与远控（feature = "cluster"）─────────────
│   ├── agent/                       # commands、device_info、hunt、outbox、policy_sync    ← agent/
│   ├── master/
│   │   ├── mod.rs  agent_gateway.rs  control_service.rs  pg.rs  store.rs        ← master/ 同名
│   │   └── state/                   # 拆分 4343 行的 state.rs：
│   │       ├── mod.rs               #   SharedState、Inner、RetentionConfig
│   │       ├── agents.rs            #   设备注册、在线状态、设备码
│   │       ├── commands.rs          #   下发命令与参数校验
│   │       ├── hunts.rs             #   狩猎任务与选择器
│   │       ├── remote.rs            #   远程会话
│   │       ├── policy.rs            #   策略版本
│   │       └── audit.rs             #   审计链（hash、校验、锚定）
│   ├── controlapi/                  # auth、http（1638 行，按路由分 routes/*.rs）、oidc、proxy、sse、web ← controlapi/
│   ├── tunnel/                      # client、edge                                        ← tunnel/
│   ├── remote/                      # capture、input、toolkit（1525 行，拆 shell.rs / files.rs） ← remote/
│   └── security/                    # pki、tls                                            ← security/
│
├── ui/                              # ───────────── 界面 ─────────────
│   ├── mod.rs                       # RansomGuardApp 结构、new()、update() 帧循环（≤ 800 行）  ← ui.rs · 16226
│   ├── data.rs                      # ✅ 每帧从引擎取的只读快照 Data + snapshot()
│   ├── actions.rs                   # UiAction 与 apply_actions（界面 → 引擎的唯一出口）
│   ├── frame.rs                     # draw_with_scroll_metrics：顶栏 + 页面容器 + 弹窗调度
│   ├── shell.rs                     # 顶栏、二级页签、分区映射                            ← ui/shell.rs
│   ├── theme.rs                     # 云白 / 石墨两套配色                                 ← ui/theme.rs
│   ├── style.rs                     # ✅ 字体加载、CJK 基线修正、egui 样式
│   ├── icons.rs                     # ✅ 应用图标读取
│   ├── kit/                         # 公共组件（页面只能用这里的组件）                    ← ui/kit.rs · 997
│   │   ├── mod.rs                   #   常量：CONTROL_H、CARD_PAD、RADIUS、ROW_ACTION_W
│   │   ├── button.rs                #   button、action_button、seg_tab、switch
│   │   ├── form.rs                  #   text_input、search_box、form_row、setting_switch、number_row
│   │   ├── list.rs                  #   list_row、cell、list_pager、empty_state
│   │   ├── card.rs                  #   card、surface、page_header、page_title、sub_section
│   │   ├── badge.rs                 #   pill、tag、chip、tag_pill
│   │   ├── chart.rs                 #   metric_row、bar_row、趋势图、统计卡
│   │   └── format.rs                #   数值格式化
│   ├── overlays/                    # 全局浮层
│   │   ├── ransom_scene.rs          #   勒索现场全屏告警                                  ← draw_ransom_scene · 684
│   │   ├── trial_gate.rs            #   试用到期                                          ← draw_trial_gate
│   │   ├── list_modal.rs            #   列表编辑弹窗                                      ← draw_list_modal
│   │   ├── onboarding.rs            #   新手引导
│   │   └── toast.rs                 #   提示条
│   ├── bigscreen.rs                 # 实时大屏                                            ← draw_big_screen 等 · ~1000
│   ├── doc_shots.rs                 # 文档截图自动化（只在环境变量开启时生效）            ← doc_shot_apply 等
│   ├── remote/                      # ✅ 集群远控窗口：mod（主界面）、client（接口）、viewer（画面与键鼠）、labels、style ← ui/remote.rs · 1863
│   ├── pages/                       # 按顶栏分组，一个页面一个文件，页面只组合 kit 组件
│   │   ├── home.rs                  #   首页 + 查杀（进度、结果、自定义）                ← ui/home.rs
│   │   ├── protect/                 #   「防护中心」
│   │   │   ├── protect.rs           #     防护设置                                        ← ui/home.rs tab_protect
│   │   │   ├── virus.rs             #     病毒库                                          ← tab_virus · 374
│   │   │   ├── vault.rs             #     文件保险箱                                      ← tab_vault · 440
│   │   │   ├── canaries.rs          #     诱饵文件                                        ← tab_canaries 等 · 731
│   │   │   └── settings/            #     ✅ 高级设置（按卡片拆，主函数只按顺序调用各卡片）
│   │   │       ├── mod.rs  response.rs  appearance.rs  notify.rs  license.rs
│   │   │       └── engine.rs  lists.rs  storage.rs  about.rs
│   │   ├── logs/                    #   「安全日志」
│   │   │   ├── alerts.rs            #     安全事件                                        ← tab_alerts、alert_row
│   │   │   ├── quarantine.rs        #     隔离区                                          ← ui/home.rs tab_quarantine
│   │   │   ├── flow.rs              #     攻击链路                                        ← tab_flow、draw_flow_chain · 500
│   │   │   └── response/            #     处置记录与恢复工具（2126 行，拆开）
│   │   │       ├── mod.rs           #       处置记录                                      ← tab_response
│   │   │       ├── rescue.rs        #       解密救援                                      ← rescue_card、known_plaintext_card
│   │   │       ├── keys.rs          #       密钥提取                                      ← key_card、export_key_report
│   │   │       └── evidence.rs      #       取证封存、家族、备份、DLL 劫持                ← seal_card、family_card、backup_card、dll_card
│   │   └── tools/                   #   「安全工具」
│   │       ├── checks.rs            #     安全体检                                        ← tab_checks、sysaudit_card
│   │       ├── process/             #     ✅ 进程管理：mod（页面）、columns（列定义）、trend（趋势）、icon
│   │       ├── behavior.rs          #     行为分析                                        ← tab_behavior · 565
│   │       ├── network.rs           #     网络连接                                        ← tab_network、NetSummary · 627
│   │       └── intel.rs             #     威胁情报                                        ← tab_intel · 733
│   └── layout_tests.rs              # ✅ 布局测试（后续按页面分到各页面文件）              ← ui.rs layout_tests · ~800
│
└── bin/
    ├── ransom-guard-setup.rs        # 安装向导（1038 行，拆出 setup/ 下的步骤页）
    ├── ransom-guard-master.rs  ransom-guard-control.rs  ransom-guard-demo-cluster.rs
```

### 2.3 目录约定

- **模块入口**：目录用 `mod.rs` 只做声明和 `pub use`，不写逻辑（`engine/mod.rs` 的 `EngineHandle` 例外）。
- **可见性**：跨层只暴露 `pub` 的最小接口；层内共享用 `pub(crate)` / `pub(in crate::ui)`，禁止整层 `pub use *`。
- **命名**：文件名 = 用户看到的功能名的英文（`quarantine.rs` 就是「隔离区」）；`domain` 放类型，同名 `engine` 文件放逻辑，不再有两个都叫 `vault` 的实现。
- **测试**：单元测试跟着被测文件走（`#[cfg(test)] mod tests`）；跨模块的演练与评测留在 `tests/`。
- **规模**：单文件超过 1 500 行必须拆，上面已标出现存的 10 个超标文件和拆法。

### 2.4 迁移对照（现在 → 目标）

| 现在 | 目标 | 说明 |
|------|------|------|
| `src/ui.rs` | `ui/mod.rs` + `ui/pages/**` + `ui/overlays/**` + `ui/bigscreen.rs` + `ui/doc_shots.rs` | 按页面拆，已用调用关系分析确认每个辅助函数的归属 |
| `src/ui/home.rs` | `ui/pages/home.rs`、`pages/protect/protect.rs`、`pages/logs/quarantine.rs` | 一个文件只放一个页面 |
| `src/main.rs` | `main.rs` + `app/cli/*` + `app/daemon/*` | 20 个 `run_*` 一个文件一个 |
| `src/core/*`（34 个平铺文件） | `engine/{sensors,detect,respond,scan,recovery}` + `services/*` | 引擎与外围服务分开 |
| `src/core/esf*.rs`、`etw.rs` | `platform/mac/esf/`、`platform/win/etw.rs` | 平台代码收口 |
| `src/model/` + `constants/` + `protocol/` | `domain/` | 纯类型合并 |
| `src/model/shared.rs` | `engine/state/*` | 第 4 阶段拆分 |
| `src/agent` `master` `controlapi` `tunnel` `remote` `security` | `cluster/*` | 加 `cluster` feature，单机版可不编译 |
| `src/config/` | `services/config/` + `domain/settings.rs` | 读写落盘归服务，校验规则归领域 |

## 3. 分阶段实施

每阶段一个（或数个）提交，完成标准统一为：`cargo test --lib` 全过、Windows 交叉编译通过、clippy 无新增警告、
勒索演练与有毒环境评测结果不退化、界面截图巡检无错位。

### 阶段 1：界面拆分（进行中，预计 2–3 天）
1. ✅ 新建 `ui/kit.rs`，合并两套组件（按钮、输入框、分段标签、胶囊、卡片、页标题、列表行、指标行、条形行、设置行）。
2. ✅ 44 处 egui 默认按钮统一为 `action_button`；输入框 / 按钮 / 分段标签统一高度 `CONTROL_H`。
3. ✅ 入口去重：查杀并入首页，删除「病毒查杀」「安全总览」页与首页模块入口、顶栏铃铛；顶栏收敛为
   首页 / 防护中心 / 安全日志 / 安全工具，页面从 19 个减到 15 个，`ui.rs` 从 16 762 行降到 16 226 行。
4. ✅ `ui.rs` 按页面拆到 `ui/pages/**`、`ui/overlays/**` 等 40 余个文件（纯移动，不改逻辑），`ui/mod.rs` 只剩 App 结构与帧循环（约 720 行）；
   `home.rs` 拆成首页 / 防护设置 / 隔离区；高级设置按卡片、进程管理按职责、远控窗口按功能再拆一层；界面层不再有超过 1 500 行的文件。
5. ✅ `kit.rs` 拆成 `kit/` 目录（button、form、card、list、badge、chart、format）。
6. 页面内残留的手写布局（`ui.horizontal` + 魔法数字）逐页替换为组件；截图巡检逐页验收。

### 阶段 2：入口瘦身 ✅
1. ✅ `main.rs` 从 2 161 行缩到 5 行，只调用 `ransom_guard::app::main_entry()`。
2. ✅ 20 个 `run_*` 与 26 个内联命令分支搬到 `app/cli/*.rs`；每个分支原样变成 `cmd_xxx(&Ctx) -> AppResult<Flow>`，
   `Flow::Done` 对应原来的 `return Ok(())`，`process::exit` 原样保留，所以退出码与析构顺序都不变。
3. ✅ 命令按历史顺序放进两条链（自保护启动前 / 后）依次执行；守护流程拆成 `bootstrap` → `spawn_background` → `run_foreground`。
4. 待做：用子命令表自动生成 `--help`。

### 阶段 3：`core/` 按业务域分目录 ✅
1. ✅ `core/` 拆为 `engine/{sensors,detect,respond,scan,recovery}`、`services/` 与顶层 `util/`，`core/` 已删除。
   - `engine/sensors`：watch/、collect/、sysaudit、esf、esf_native、etw（esf / etw 依赖引擎状态，阶段 4 拆出事件通道后再下沉到 `platform/`）
   - `engine/detect`：原 detect/ + attribution、behavior、correlate、dllhijack、family、hunt
   - `engine/respond`：原 respond/ + remediate
   - `engine/scan`：scan（mod.rs）+ virusdb、intel_scan、keyscan、sandbox、memscan
   - `engine/recovery`：rescue/、cryptorecover、keystream、backup、vault、forensics
   - `services`：audit/、http、intel、license、notify、offline、patch、plugin、selfprotect、store、trial、update
2. ✅ 102 个文件里的 `crate::core::*` / `ransom_guard::core::*` 一次性改写为新路径，分组导入逐项展开；不保留旧路径转发。
3. ✅ `model/` + `constants/` + `protocol/` 合并为 `domain/`；`Shared` 移到 `engine/state/shared.rs`（阶段 4 再拆）。

### 阶段 4：拆掉 `Shared` 上帝对象（3–4 天，风险最高，单独评审）

进度：
- ✅ 第 1 步：界面后台任务状态（病毒库操作、行为采集、安全审计、应急恢复、证据封存，共 14 个字段与 6 个写入方法）
  移出 `Shared`，放到界面自有的 `ui::tasks::UiTasks`。界面发起的任务不再占用引擎锁；加锁顺序约定先 `Shared` 后 `UiTasks`。
1. 按读写方分组 84 个字段：
   - **快照类**（进程、连接、服务、活动）：采集线程整体替换 → 用 `ArcSwap<Snapshot>`，UI 无锁读。
   - **事件类**（告警、处置记录、ESF 事件）：追加写为主 → 独立 `AlertStore`，内部有界队列 + 订阅通知。
   - **配置类**（Settings、病毒库、情报）：低频写 → `RwLock`，写入走单一入口并负责落盘。
   - **界面临时态**（各种 `*_message`、`*_scanning`）：移回 UI 自己的状态，不进共享区。
2. 引入 `EngineHandle`（各 store 的句柄集合）替代 `Arc<Mutex<Shared>>` 传参；先做兼容层，按模块逐个迁移。
3. 每迁一个 store：跑演练与评测，确认处置时延不退化。

### 阶段 5：平台抽象收口（2 天）✅ 基本完成
已落地（按「系统能力」而不是按操作系统分文件，每个文件内部用 `cfg` 选实现，对上只暴露一个函数或常量）：

| 平台模块 | 内容 | 原位置 |
|---|---|---|
| `platform::fs` | inode / 权限位 / ctime、云占位符、查杀缓存指纹、`HAS_INODE`、`CASE_INSENSITIVE_PATHS` | rescue、scan、vault |
| `platform::paths` | 用户目录、快速 / 全盘查杀目录、DLL 劫持目录、离线内存载体 | scan、dllhijack、backup、offline |
| `platform::restore_points` | APFS 快照 / 卷影副本的枚举、挂载、创建（`open` 接收引擎的挑选规则） | rollback、snapshot |
| `platform::backup` | 本地快照清单、云同步目录探测 | backup |
| `platform::memory` | 进程内存逐区读取（特征匹配留在引擎） | memscan |
| `platform::{dump, sign, procinfo, logins}` | 内存转储、Authenticode、ps/lsof/xattr 采集、登录与开机审计 | forensics、dllhijack、behavior、sysaudit |
| `platform::{tamper, keepalive, machine, installer}` | 防篡改文件锁、保活注册状态、机器码、安装包落地 | selfprotect、sandbox、license、update |
| `platform::{open_url, no_console_window, spawn_idle_child, HAS_NATIVE_ESF}` | 小工具与能力常量 | update、vault、sandbox、esf_native |

结果：`engine/` 与 `services/` 的系统分支从 74 处降到只剩下面两类：
- **ETW / ESF 事件源**：它们把内核事件直接喂给引擎（依赖 `Shared` 与行为引擎），放进 `platform/` 会让平台层反向依赖引擎。
  保持在 `engine/sensors/`，平台判断只在模块入口一处；等阶段 4 拆出事件通道（`FileEvents` trait + channel）后再下沉。
- **检测改动未提交的 3 个文件**（attribution、clonevault、manager）：检测回归修好、改动提交后再收口。

约束：平台层只依赖 `domain` 与 `util`（为此 `CarrierKind` 移入 `domain::offline`，`tail_trimmed` 移入 `util::text`）。

### 阶段 6：拆 Cargo workspace（1–2 天，可选）
```
crates/
├── rg-domain     # 纯类型
├── rg-platform
├── rg-engine     # 检测 / 处置 / 查杀 / 恢复
├── rg-services
├── rg-cluster    # agent、master、tunnel、remote，feature 开关
├── rg-ui
└── rg-app        # 二进制：ransom-guard、ransom-guard-setup、ransom-guard-master …
```
收益：改界面不重编引擎；单机版可以不编集群与远控；各 crate 能单独跑测试。

## 4. 约定（重构期间与之后都遵守）

- **一个文件一个职责**，超过 1 500 行必须拆；页面文件只组合 `ui/kit` 组件，不写魔法数字布局。
- **同一功能只有一个入口**（界面与代码都是）：开关只在一处，组件只有一个实现。
- **纯移动与改逻辑分开提交**：移动提交里不改任何行为，评审只看路径变化。
- **静态检查**：本机需安装 clippy（`rustup component add clippy`）；当前存量约 230 条风格类警告（不含生成代码），
  新代码不得新增，存量按目录逐步清理，清零后在 CI 加 `cargo clippy -- -D warnings`。
- **平台分支只出现在 `platform/`**。
- **共享状态只通过 store 句柄访问**，禁止新增 `Shared` 字段。

## 5. 风险与回退

| 风险 | 缓解 |
|------|------|
| 大量路径改动导致合并冲突 | 每阶段集中一两天完成并立即合入 master；期间暂停其他大改 |
| 拆 `Shared` 引入竞态或处置变慢 | 阶段 4 单独评审；逐 store 迁移，每次跑演练 + 两轮有毒环境评测，对比拦截时延与损失文件数 |
| Windows 端回归只能在 CI 发现 | 每个提交都跑 Windows 交叉编译；阶段 5 完成前不动 Windows 专属逻辑 |
| 布局测试依赖旧函数名 | 测试随页面一起搬到 `ui/pages/*` 的 `#[cfg(test)]` 中 |

## 6. 建议顺序与工期

阶段 1（界面）✅ → 阶段 2（入口）→ 阶段 3（目录）→ 阶段 5（平台）→ 阶段 4（状态）→ 阶段 6（workspace）。
前三个阶段基本是纯移动，风险低、见效快，约一周；阶段 4、5 涉及运行时行为，各自单独评审；阶段 6 视编译速度需求再定。

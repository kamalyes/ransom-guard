# 规则文件格式

命令行特征规则以 YAML 维护在 `rules/` 目录，运行时从外部加载，不编译进二进制；加载与校验逻辑在 `src/engine/detect/registry.rs` 与 `src/engine/detect/schema.rs`

## 1 文件位置与加载

| 文件 | 内容 |
|---|---|
| `rules/windows/command.yaml` | Windows 命令与载荷特征（卷影删除、备份删除、Defender/防火墙篡改、下载执行等） |
| `rules/macos/command.yaml` | macOS 防御规避特征（Time Machine 快照、APFS 卷、SIP、Gatekeeper、防火墙） |
| `rules/posture/policy.yaml` | 安全自检策略（见「安全自检策略」） |
| `rules/signature/macos.yaml` | macOS 代码签名策略（见「代码签名策略」） |

- 规则目录查找顺序：
  1. 环境变量 `RANSOM_GUARD_RULES_DIR` 指定的目录
  2. 可执行文件同目录的 `rules/`
  3. 可执行文件上级目录的 `rules/`（适配 `bin/` 分发）
  4. 可执行文件上级目录的 `Resources/rules/`（适配 macOS App Bundle）
  5. 当前工作目录的 `rules/`
- 加载顺序：递归扫描目录下 `.yaml` / `.yml`（跳过 `posture/` 与 `signature/` 策略目录），优先加载 `windows/command.yaml`，其次 `macos/command.yaml`，其余按路径排序；合并后保持原有告警顺序；当前所有规则对所有平台同时生效，不做平台过滤
- 规则首次检测时解析并缓存（`OnceLock`）；修改 YAML 后需重启程序
- 单个文件解析失败会跳过该文件并记录加载警告，其余文件继续加载；没有内置命令规则兜底，规则缺失时仅命令行规则不生效，其余进程 / 持久化 / 网络检测不受影响
- 界面「总览 → 运行状态 → 规则库」会显示规则数量、来源目录与解析警告；命令行启动时解析警告输出到 stderr
- 其它检测规则（进程路径、7045 事件、服务/launchd 路径、C2 黑名单与 443 外联）仍在代码中实现，按领域位于 `core/detect/rules_process.rs`、`rules_persistence.rs`、`rules_network.rs`

## 2 YAML 结构

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `version` | 整数 | 否（默认 1） | 当前仅支持 `1`，其他值解析失败 |
| `command_rules` | 列表 | 否 | 命令行规则列表 |
| `command_rules[].pattern` | 字符串 | 是 | 子串匹配特征；解析时 trim 并转小写，与进程命令行小写后执行 `contains`；空字符串非法 |
| `command_rules[].title` | 字符串 | 是 | 规则描述；告警标题为 `可疑命令: <title>`，去重键为 `cmd:<title>:<进程路径或名称>:<10分钟时间桶>`；空字符串非法 |
| `command_rules[].severity` | 字符串 | 是 | `critical` / `high` / `medium` / `info`，对应严重 / 高危 / 中危 / 提示；其他值解析失败 |
| `command_rules[].attack` | 字符串列表 | 否 | MITRE ATT&CK 技术编号（如 `T1490`、`T1562.001`）；统一转大写并去重，写入告警 `attack` 字段 |
| `command_rules[].tags` | 字符串列表 | 否 | 兼容 Sigma 风格标签，仅识别 `attack.t1490` / `attack:t1490` 形式并规范化为 `T1490`；其他标签忽略 |
| `exceptions` | 列表 | 否 | 规则例外列表，独立于规则逻辑；支持与规则同文件或单独的 `rules/local/exceptions.yaml` |
| `exceptions[].rule` | 字符串 | 否（默认 `*`） | 目标规则 `title`，`*` 表示所有命令行规则 |
| `exceptions[].process` | 字符串 | 否 | 进程名通配符，支持 `*` 与 `?`，ASCII 大小写不敏感 |
| `exceptions[].path_contains` | 字符串 | 否 | 可执行路径子串，解析时转小写 |
| `exceptions[].cmd_contains` | 字符串 | 否 | 命令行子串，解析时转小写 |
| `exceptions[].reason` | 字符串 | 是 | 例外原因，不能为空，写入规则审计信息 |
| `exceptions[].owner` | 字符串 | 否（默认 `local`） | 负责人 / 团队，用于审计与过期复核 |
| `exceptions[].expires_at` | 字符串 | 否 | `YYYY-MM-DD`（当天 23:59:59 UTC 过期）或 Unix 秒；过期后例外自动失效；不填表示长期有效 |

`process` / `path_contains` / `cmd_contains` 至少需要指定一个，避免无条件全局例外

示例：

```yaml
version: 1
command_rules:
  - pattern: "vssadmin delete shadows"
    title: "删除卷影副本"
    severity: critical
    attack: ["T1490"]
  - pattern: "csrutil disable"
    title: "关闭 SIP 系统完整性保护"
    severity: high
    tags: ["attack.t1562.001"]
```

## 2.1 规则例外（exceptions）

参考 Falco `exceptions`、Sigma `Filters`、Elastic rule exceptions 与 Wazuh level-0 子规则，误报治理不修改原始规则，而是独立维护带原因、负责人和过期时间的例外

示例 `rules/local/exceptions.yaml`：

```yaml
version: 1
exceptions:
  - rule: "osascript 执行 Shell 脚本"
    process: "company-helper*"
    path_contains: "/opt/company"
    cmd_contains: "do shell script"
    reason: "内部自动化脚本"
    owner: "IT"
    expires_at: "2027-01-31"
  - rule: "可疑命令: 编码 PowerShell"
    process: "deploy-agent"
    reason: "发布系统临时使用编码命令"
    owner: "SRE"
    expires_at: "2027-06-30"
```

- 例外仅作用于命令行规则匹配；ESF `exec` 事件与周期进程检测共用同一套例外
- 过期例外会被忽略，但保留在文件中便于审计和续期；建议定期清理并记录复核结果
- 例外文件可以只包含 `exceptions`，不需要 `command_rules`
- 规则命中但被例外过滤时，不产生告警，也不标记危险进程

## 3 匹配与处置

- 每个进程的 `command_line` 转小写后逐条按文件顺序匹配 `pattern`；命中且未被 `exceptions` 过滤时产生告警并标记危险进程，规则携带的 ATT&CK 标签写入告警并在界面/导出/集群上报中保留
- 命令行、进程、活动、网络告警使用 `规则 + 进程路径/名称 + 10 分钟时间桶` 去重，避免同一误报随 PID 变化重复产生
- 仅 `critical` 告警在非演示、未暂停防护且开启对应开关时进入自动处置；`high` / `medium` / `info` 只预警
- `--demo` 与 `--check` 不执行真实处置

## 4 校验与回归

- 单元测试：`core::detect::schema` 覆盖合法解析、字段为空、未知 severity、错误版本、非法 YAML、`attack` / Sigma `tags` 规范化以及 `exceptions` 解析、作用域匹配、过期失效与非法例外；`core::detect::registry` 覆盖外置规则加载、内置规则数量、ATT&CK 标签、缺失目录提示、单文件失败不影响其他文件与仅含 `exceptions` 的例外文件；`core::detect::signature_policy` 覆盖默认策略、优先级、同优先级 deny、通配符、`certificate` 规则、`paths` / `exclude_paths` 路径作用域、白名单默认拒绝与非法文档；`core::detect::rules_signature` 覆盖 macOS 系统二进制签名判定；`core::esf` 覆盖事件解析（`exec` 含事件签名 / `mmap` / `close(modified)` / `mount` / `unmount` / `fork` / `exit` / `auth_*`）、exec 命令规则命中、蜜罐/后缀文件事件、进程链与事件流统计、AUTH 事件解析/决策/响应写回与事件流消费；`core::respond::file_guard` 覆盖诱饵/勒索后缀拦截与开关；`core::intel` 覆盖 IOC 解析、存储匹配、缓存 TTL、本地订阅同步、厂商响应解析与私网 / 回环 / 链路本地 IP 过滤；`core::memscan` 覆盖 ASCII/UTF-16LE 缓冲扫描、文件流式扫描、特征构造与自身进程内存扫描
- 修改规则后运行：

```zsh
cargo test
cargo run -- --demo --check
```

- `--demo --check` 预期保持 `risk=100 alerts=19 checks=8 procs=6 conns=3 warnings=-`

## 安全自检策略（rules/posture/*.yaml）

安全自检项采用 Wazuh SCA 风格外置策略，文件位于 `rules/posture/*.yaml`（多个文件按文件名排序合并）；未找到外置文件时使用内嵌默认策略兜底字段说明：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `version` | 整数 | 否 | 当前仅支持 `1` |
| `checks[].id` | 字符串 | 是 | 检查项唯一标识，同时作为告警去重键 `posture:<id>` |
| `checks[].condition` | 字符串 | 否 | 判定条件名，缺省同 `id`；必须是已实现条件之一，否则解析失败 |
| `checks[].platform` | 字符串 | 否 | `any`（默认）/ `windows` / `macos`，按主机平台过滤 |
| `checks[].category` | 字符串 | 是 | 自检分类（如 失陷痕迹 / CVE/补丁 / 暴露面 / 防护状态） |
| `checks[].severity` | 字符串 | 是 | `critical` / `high` / `medium` / `info` |
| `checks[].title` | 字符串 | 是 | 检查项标题 |
| `checks[].advice` | 字符串 | 是 | 处置建议 |
| `checks[].attack` | 字符串列表 | 否 | ATT&CK 技术编号，随自检项与告警展示/导出/集群上报 |
| `checks[].enabled` | 布尔 | 否 | 默认 `true`，设为 `false` 可禁用该检查项 |

已实现条件：`ioc_remnants`、`patch_stale`、`os_outdated`、`smb1_enabled`、`rdp_enabled`、`winrm_enabled`、`risky_ports`、`firewall_off`、`defender_off`、`remote_tools`、`mac_sip_off`、`mac_filevault_off`、`mac_gatekeeper_off`示例：

```yaml
version: 1
checks:
  - id: firewall_off
    condition: firewall_off
    platform: any
    category: 防护状态
    severity: high
    title: 系统防火墙未启用
    advice: 立即启用系统防火墙，仅放行业务必要端口与可信来源地址
    attack: ["T1562.004"]
    enabled: true
```
- 打包分发时需将 `rules/` 目录随可执行文件一起分发

## 代码签名策略（rules/signature/*.yaml）

macOS 代码签名策略采用 Santa 规则模型，文件位于 `rules/signature/*.yaml`（多个文件按文件名排序合并，规则追加，`default_action` 以首个显式声明为准）；未找到外置文件时使用内嵌默认策略兜底（`default_action: allow`、无规则，不产生误报）加载与校验逻辑在 `src/engine/detect/signature_policy.rs`，进程检测在 `src/engine/detect/rules_signature.rs`，签名提取在 `src/platform/mac/signature.rs`

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `version` | 整数 | 否 | 当前仅支持 `1` |
| `default_action` | 字符串 | 否 | `allow`（默认）/ `deny`；未命中任何规则时采用；设为 `deny` 即白名单模式，未签名二进制也会命中 |
| `rules[].type` | 字符串 | 是 | `binary`（文件 SHA-256）/ `certificate`（叶子签名证书 DER SHA-256）/ `team_id` / `signing_id` / `cdhash` / `identifier`，也接受 `target` 别名 |
| `rules[].paths` | 字符串数组 | 否 | 可选路径作用域（通配符，大小写不敏感）；非空时仅路径命中任一模式规则才生效，也接受单值 `path` 别名 |
| `rules[].exclude_paths` | 字符串数组 | 否 | 可选排除路径；路径命中任一模式时规则不生效 |
| `rules[].value` | 字符串 | 是 | 匹配值，解析时 trim 并转小写；支持 `*` 任意长度与 `?` 单字符通配，ASCII 大小写不敏感 |
| `rules[].action` | 字符串 | 是 | `allow` / `deny`（兼容 `allowlist` / `denylist` / `block`） |
| `rules[].title` | 字符串 | 否 | 规则标题，缺省为 `<type> <value>`；命中告警标题为 `签名策略拦截: <title>` |
| `rules[].severity` | 字符串 | 否 | 默认 `high`；`critical` / `high` / `medium` / `info` |
| `rules[].attack` | 字符串列表 | 否 | ATT&CK 技术编号；缺省 `deny` 告警使用 `T1553.002` |
| `rules[].tags` | 字符串列表 | 否 | 兼容 Sigma 风格标签（`attack.t1553.002` → `T1553.002`） |

- 判定顺序：`binary`（0）> `certificate`（1）> `team_id`（2）> `signing_id`（3）> `cdhash`（4）> `identifier`（5），取最高优先级命中规则；同优先级 `deny` 胜出；未命中时采用 `default_action`
- 路径作用域：规则可配置 `paths` / `exclude_paths`（通配符，大小写不敏感）；`paths` 非空时仅匹配路径生效，`exclude_paths` 命中则规则跳过；调用方未提供路径时带作用域规则保守不命中
- 签名来源：`/usr/bin/codesign -dv --verbose=4 <path>`，解析 `Identifier` / `TeamIdentifier` / `CDHash` / `Authority` / `Platform identifier` / `Signature=adhoc`；Signing ID 为 `<TeamID>:<Identifier>`、`platform:<Identifier>` 或 `<Identifier>`；按路径 + mtime + 文件大小缓存；ESF exec 事件自带 `team_id` / `signing_id` / `cdhash` / `identifier` 时直接使用事件签名，免去 `codesign` 调用
- 二进制 SHA-256 仅在策略包含 `binary` 规则时计算；叶子证书 SHA-256 仅在包含 `certificate` 规则时通过 `codesign -d --extract-certificates=<prefix>` 导出 `cert0` 后计算；均按路径 + mtime + 文件大小缓存
- 告警去重键 `sig:<pid>:<type>:<value>:<path>`（ESF exec 为 `esf:sig:<pid>:<type>:<value>:<path>`）；ESF `mmap` 可执行映射命中拒绝规则或来自 `/tmp` `/private/tmp` `/var/tmp` `/Users/Shared` `/Library/Caches` 时产生告警
- ESF `auth_exec`（或 `auth` + `action:"exec"`）按同一签名策略返回 `allow` / `deny`：`shield_enabled` 与 `exec_guard_enabled` 开启时，策略拒绝则 deny 并产生「ESF AUTH_EXEC 已阻止未授权程序执行」严重告警（去重键 `esf:auth:exec:<pid>:<path>:<10分钟桶>`）

示例：

```yaml
version: 1
default_action: deny
rules:
  - type: team_id
    value: "TEAM123456"
    action: allow
    title: "允许公司签名程序"
  - type: signing_id
    value: "com.apple.*"
    action: allow
    title: "允许 Apple 平台程序"
  - type: binary
    value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    action: deny
    title: "禁止已知恶意二进制"
    severity: critical
    attack: ["T1553.002"]
```

## ESF 事件流格式（--esf-feed）

原生 ESF 客户端需要 Apple 特批的 `com.apple.developer.endpoint-security.client` entitlement；未具备时通过 `--esf-feed <path>`（或环境变量 `RANSOM_GUARD_ESF_FEED`）接入外部已授权 ESF 采集端输出的 JSONL 事件流（文件、FIFO 或 `-` 表示 stdin）每行一个 JSON 对象，`event`（或 `type` / `event_type`）支持 `exec` / `mmap` / `close` / `mount` / `unmount` / `fork` / `exit` / `rename` / `unlink` / `write` / `open` 与 `auth_*`，可带 `NOTIFY_` / `es_event_type_` / `es_event_` / `auth_` 前缀；`auth` 通用事件通过 `action` 字段区分操作

| 事件 | 字段 | 行为 |
|---|---|---|
| `exec` | `pid`、`ppid`、`path`、`args`（数组或字符串）；可选签名 `team_id` / `signing_id` / `cdhash` / `identifier` / `authorities` / `signature` | 复用代码签名策略与命令行规则检测（事件带签名时免去 `codesign` 调用），命中告警并标记危险进程 |
| `mmap` | `pid`、`path`、可选 `protection` / `flags`（含 `exec` 或 `x` 视为可执行，缺省视为可执行） | 非可执行映射忽略；命中签名策略拒绝或来自可疑目录时告警 |
| `close` | `pid`、`path`、`modified`（布尔或 `"true"`） | 仅 `modified=true` 视为文件写入事件，复用诱饵/勒索后缀检测 |
| `mount` / `unmount` | `pid`、`path`（或 `mount_point`，缺省 `/`） | 产生中危「ESF 检测到文件系统挂载/卸载」告警（`T1091` / `T1562.001`） |
| `fork` | `pid`（父进程，或 `parent_pid` / `ppid`）、`child_pid`（或 `child` 对象内的 `pid`） | 维护 PID→父 PID 映射（上限 8192，超限清空），用于 exec / AUTH 告警中的进程链展示 |
| `exit` | `pid` | 从进程链映射移除该 PID；所有事件统一累计 ESF 事件流统计（处理数 / exec / 文件 / allow / deny / 错误 / 最近时间），设置页展示 |
| `rename` | `pid`、`path`（或 `source`）、`target`（或 `dest` / `new_path`） | 源/目标任一为诱饵则校验哈希与熵值；目标命中勒索后缀则采样熵值告警 |
| `write` / `open`（写模式） | `pid`、`path`（`open` 需 `action` / `mode` 含 `write` / `create` / `modify`） | 诱饵校验与勒索后缀检测，只读 `open` 忽略 |
| `unlink` | `pid`、`path` | 诱饵校验与勒索后缀检测 |
| `auth_open` / `auth_write` / `auth_create` | `id`、`pid`、`path`（`auth_open` 可带 `action` / `mode`） | 调用文件驱动拦截决策并写回 allow / deny；只读 open 放行 |
| `auth_rename` | `id`、`pid`、`path`（或 `source`）、`target`（或 `dest` / `new_path`） | 源/目标任一为诱饵或目标为勒索后缀则 deny |
| `auth_unlink` | `id`、`pid`、`path` | 诱饵路径 deny，其余 allow |
| `auth_exec` | `id`、`pid`、`path`（或 `executable`）；可选事件签名 `team_id` / `signing_id` / `cdhash` / `identifier` / `authorities` / `signature` | 按代码签名策略返回 allow / deny（事件带签名时免去 `codesign` 调用）；拒绝时产生执行拦截告警 |
| `auth`（通用） | `id`、`action`（`open` / `write` / `create` / `rename` / `unlink` / `exec`）、`path`、可选 `target` | 按 `action` 归一化后走同一决策（`exec` 走签名策略，其余走文件驱动拦截策略） |

- AUTH 事件必须带 `id`（或 `seq` / `event_id` / `auth_id`），否则解析报错并跳过
- 文件决策规则（`src/engine/respond/file_guard.rs`）：`shield_enabled=false` 或 `file_guard_enabled=false` 时全部 allow；只读操作 allow；诱饵蜜罐路径的写 / 创建 / 改名 / 删除 deny；写入或改名为 `watch_exts` 中的勒索后缀 deny；删除勒索后缀文件 allow；其余 allow
- 蜜罐进程溯源：ESF notify 事件与 AUTH 拦截按 PID 调用 `platform::process_identity`（macOS libproc / Windows QueryFullProcessImageNameW）解析进程名与可执行路径并结合进程快照补充命令行，更新对应诱饵的状态、最近进程、操作、时间与命中次数，AUTH 拦截标记为 `攻击已拦截`；AUTH 只读打开诱饵记录为 `访问触发`（不产生高危告警避免 Spotlight/备份刷屏）；普通文件事件无 PID 时按命令行引用匹配或唯一危险进程归因，否则记为未知进程
- 执行决策规则（`decide_exec_with_sig` / `decide_exec_with_policy`）：`shield_enabled=false`、`exec_guard_enabled=false` 或平台不支持签名读取时 allow；否则调用 `rules_signature::check_path_with_sig`（`auth_exec` 事件自带签名时直接使用，免去 `codesign` 调用），策略判定 deny 时返回 deny 并附规则标题，其余 allow
- 响应格式为 JSONL，每条对应一个 AUTH 事件，默认写 stdout（`-`），也可用 `--esf-response <path>` 追加写入文件；拒绝时同时产生严重告警并标记危险进程
- 所有事件统一累计 ESF 事件流统计（处理数 / exec / 文件 / allow / deny / 错误 / 最近时间）并在设置页展示；`fork` / `exit` 维护的进程链会附加到 `exec` 与 AUTH 拦截告警详情中

示例：

```json
{"event":"exec","pid":1234,"ppid":1,"path":"/bin/sh","args":["sh","-c","vssadmin delete shadows /all"]}
{"event":"rename","pid":4321,"path":"/Users/a/Documents/report.docx","target":"/Users/a/Documents/report.docx.locked"}
{"event":"write","pid":4321,"path":"/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx"}
{"event":"fork","pid":1,"child_pid":4321}
{"event":"close","pid":4321,"path":"/Users/a/Documents/report.docx","modified":true}
{"event":"auth_write","id":101,"pid":4321,"path":"/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx"}
{"event":"auth_rename","id":102,"pid":4321,"source":"/Users/a/Documents/report.docx","dest":"/Users/a/Documents/report.docx.locked"}
{"event":"auth_exec","id":103,"pid":4321,"path":"/private/tmp/evil","team_id":"DEADBEEF","cdhash":"aabbccddeeff"}
```

响应示例：

```json
{"id":101,"action":"deny","reason":"拒绝修改/删除诱饵蜜罐文件"}
{"id":102,"action":"deny","reason":"拒绝写入/改名勒索加密后缀 .locked"}
{"id":103,"action":"deny","reason":"签名策略拒绝: 拒绝恶意 CDHash"}
```

## 云端威胁情报与内存扫描

- 威胁情报：内置 MalwareBazaar（样本哈希，需 abuse.ch Auth-Key）、ThreatFox（C2 / 载荷 IOC，需 abuse.ch Auth-Key）、URLhaus（恶意 URL，需 Auth-Key）、TweetFeed（`today.csv`，免 Key）、ThreatFeeds.io（解析站点免费源目录并发拉取，免 Key），并支持额外配置 `intel_feed_url`（HTTP(S) / `file://` / 本地绝对路径）；`--sync-intel`、启动后台线程按 `intel_refresh_hours` 自动刷新或设置页「同步威胁情报」均可触发；解析 JSON、带表头 CSV / TSV（自动识别 `url` / `ioc_value`+`ioc_type` / `sha256_hash` 等列）、ZIP 导出、TweetFeed 无表头 CSV、hosts 与纯文本，抽取 IP / 域名 / URL / SHA-256 并在全局上限内去重合并IOC 与在线信誉缓存（VirusTotal IP/文件哈希、AbuseIPDB IP，12 小时 TTL）保存在 `intel.json`；当前检测规则接入网络连接 IP（黑名单 / 情报恶意 IP）与进程可执行文件 SHA-256（恶意哈希），`IntelStore` 同时提供域名 / URL 查询接口（`is_bad_domain` / `is_bad_url`）；情报命中产生严重告警并触发钉钉 / 企业微信通知，可选推送同步新增摘要
- 内存扫描：`--scan-memory [--pid N] [--json]` 或设置页按钮；特征来自黑名单 IP、情报 IOC IP、恶意信誉缓存 IP 与勒索标记字符串（如 `vssadmin delete shadows`、`your files have been encrypted`），同时匹配 ASCII 与 UTF-16LE 编码；Windows 遍历可读内存区域（`VirtualQueryEx` + `ReadProcessMemory`），macOS 通过 `task_for_pid` + `mach_vm_region` + `mach_vm_read_overwrite` 尽力扫描；自动扫描危险进程与 `forensics/` 转储文件

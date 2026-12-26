# RansomGuard

**开源、轻量、可审计的终端勒索防护与响应（EDR）**

面向 Windows / macOS 的实时行为检测、攻击链关联、自动取证与止血终端 —— 使用 Rust + egui 构建，单二进制、零运行时依赖、规则全外置

![License](https://img.shields.io/badge/license-MIT-38bdf8)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS-0f172a)
![Rust](https://img.shields.io/badge/Rust-2021-2563eb?logo=rust&logoColor=white)
![Version](https://img.shields.io/badge/version-0.2.0-34d399)

![Ransom Guard 勒索防护：加密刚开始，就被按住](docs/images/hero.png)

> 诱饵文件触发 → 行为链判定 → 写入归因 → 冻结加密进程 → 封禁 C2 → 自动回滚被改文件 → 取证留痕，全程秒级

---

## 为什么是 RansomGuard

- **行为优先，不依赖单一特征库**：从进程、命令行、持久化、网络、文件与蜜罐六个维度识别勒索攻击链
- **本地病毒库 + 全量哈希**：内置近一年公开情报的真实恶意样本 SHA-256（4300+）与文本检测规则，支持在线更新、本地导入与情报同步；填入 MalwareBazaar 免费 Auth-Key 可一键拉取全量库（数十万条，8 字节前缀索引，百万条常驻约 8 MB）
- **规则全外置与热加载**：命令特征、安全自检策略、macOS 代码签名策略均以 YAML 维护在 `rules/`，改规则不用重新编译；运行中每 15 秒检测文件变化自动热加载，解析失败保留上一版有效规则并写入运行日志
- **不只是告警**：严重威胁自动内存取证 → 挂起 / 结束进程 → 封禁出站 IP，并通过钉钉 / 企业微信机器人实时通知
- **先冻结再判断**：可对可疑进程一键 `SIGSTOP` 冻结，立即阻断加密与外联并保留内存现场，随时 `SIGCONT` 恢复；自动处置支持「优先挂起」策略，比直接结束更保守、可回溯
- **Windows 全盘防护**：默认监控所有本地固定磁盘，盘根自动拆分为顶层数据目录并跳过 Windows / 回收站 / 恢复分区 / 浏览器缓存与构建产物，既覆盖全盘又避免事件风暴；设置页提供「全盘监控」一键填入；服务、7045 事件与 GPU 采样 15 秒低频缓存，2 秒采集循环不被重查询拖慢；通过 `NtSuspendProcess` 支持真实挂起 / 恢复；保险箱与监控路径统一分隔符与大小写
- **可解释的攻击链**：内置事件关联流水线，把「进程落地 → 持久化 → 外联 → 加密」串成可视化事件流向
- **真正能看的安全大屏**：深色石板风界面、全屏实时大屏、未处理严重告警全屏红色预警锁定，还有一只会暴走的小守卫
- **双平台完整交付**：图形化安装向导、开机自启后台守护、看门狗自愈、Windows / macOS 开箱即用
- **类 EDR 自我防护 + 离线授权码**：安装后程序包与自启配置不可被其它应用删除 / 卸载 / 篡改，卸载与关闭防护需校验本机 Ed25519 签名授权码
- **面向集群的架构骨架**：Agent / Master / Control / 远程面板，Agent 出站连接，前端只访问 Control

## 下载与安装（3 步，无需编译）

1. 在 [Releases](https://github.com/kamalyes/ransom-guard/releases) 下载对应平台压缩包
   - macOS（Apple Silicon）：`RansomGuard-0.2.0-macOS-arm64.zip`
   - macOS（Intel）：`RansomGuard-0.2.0-macOS-x64.zip`
   - Windows x64：`RansomGuard-0.2.0-Windows-x64.zip`
2. 安装
   - **macOS**：解压后双击 `Ransom Guard Installer.app`，按向导安装（会弹出一次管理员密码框）；未签名包首次打开请右键 → 打开，或先执行
     `xattr -dr com.apple.quarantine RansomGuard-0.2.0-macOS-arm64`
   - **Windows**：解压后运行 `ransom-guard-setup.exe`，按向导选择安装位置与开机自启（也可运行 `install-windows.cmd`）
3. 打开应用，跟着「新手引导」走完 5 步即可开始防护：总览 → 蜜罐诱饵 → 告警中心 → 活动监视 → 设置

> 首次启动会自动弹出 5 步引导（自动切换页面），完成或跳过后不再打扰；想重看请到「防护设置 → 重新查看新手引导」

### 体验期与激活

发布包自带 **14 天完整体验期**，首次启动自动开始计时（写入本机数据目录的 `trial.json`，绑定机器码并带哈希校验）

- 体验期内：检测、告警、取证、自动挂起 / 结束 / 封禁全部可用，顶栏显示「体验剩余 N 天」
- 体验期结束：启动即弹出**激活窗口**，展示本机机器码与授权码输入框；此时进入**只读模式**——检测 / 告警 / 取证继续工作，自动挂起、自动结束与自动封禁暂停，直到激活
- 激活方式：把机器码发给供应方换取 `RG1.xxx.xxx` 离线授权码（Ed25519 签名、绑定机器码与有效期），在弹窗或「防护设置 → 自我防护与授权激活」粘贴即可立即恢复

### 体验期防破解

- **三处互备**：体验起点同时写入 `trial.json`（带哈希校验）、`config.json` 与审计日志哈希链，删除其中任意一处都不会重置体验期，改晚起始日期会被最早记录纠正并写入审计
- **时间回拨无效**：记录已见的最晚日期 `last_seen`，把系统时间调回过去不会延长体验期
- **授权码不可伪造**：发布版固定使用内置 Ed25519 公钥，不接受环境变量替换公钥；机器码与授权码的绑定关系无法用环境变量覆盖（两者仅 debug 构建可用于测试）
- **记录被改动即收紧**：`trial.json` 签名不符、JSON 损坏或机器码不符时，直接按体验期结束处理，进入只读模式而不是重置体验期

```bash
# 查看本机机器码（发给供应方）
ransom-guard --machine-code
```

> 开发 / 巡检时可在 debug 构建设置 `RANSOM_GUARD_TRIAL_DAYS=1`（体验天数）或 `RANSOM_GUARD_TRIAL_EXPIRED=1`（强制按已到期处理）预览激活弹窗，发布构建会忽略这两个变量

### Windows 包签名（自签证书）

Windows 包内所有 `.exe` 均已做 Authenticode 签名，自签公钥证书随包提供：`ransom-guard-codesign.crt`

自签证书不在公共信任链中，首次运行 SmartScreen 仍会提示「未知发布者」，信任后即显示发布者名称：

- 图形界面：右键 `ransom-guard-codesign.crt` → 安装证书 → 本地计算机 → 放入「受信任的根证书颁发机构」
- 管理员 PowerShell：`certutil -addstore Root ransom-guard-codesign.crt`

```powershell
# 校验签名状态与签名者
Get-AuthenticodeSignature .\ransom-guard.exe | Format-List Status, SignerCertificate
```

重新生成证书并签名（私钥只留在本地 `pki/`，已被 .gitignore 忽略）：

```bash
openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -keyout pki/windows-codesign.key -out pki/windows-codesign.crt \
  -subj "/C=CN/O=RansomGuard/CN=RansomGuard Self-Signed Code Signing" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=critical,codeSigning"
bash scripts/package-release.sh --no-build   # 打包时自动用 pki/ 下的证书签名
```

## 界面预览

![首页](docs/images/home.png)

*首页：一屏看清防护状态，快速查杀 / 全盘查杀 / 自定义查杀直接在这里发起，右侧是防护项与防护数据*

![界面巡览](docs/images/demo-tour.gif)

### 勒索现场：加密一开始就接管

检测到勒索行为时自动全屏接管：展示入口进程、行为判定、被改文件与外联 C2，冻结进程、封禁出站、回滚文件都在同一屏完成

![勒索现场](docs/images/demo-lockdown.gif)

### 查杀结果与深色主题

| 查杀结果 | 深色「石墨」主题 |
| --- | --- |
| ![查杀结果](docs/images/scan.png) | ![深色主题](docs/images/home-dark.png) |
| 勾选后一键处理，移入隔离区可随时恢复；误报可直接加入信任区 | 浅色「云白」与深色「石墨」两套主题，右上角一键切换 |

### 防护中心

| 防护设置 | 病毒库 |
| --- | --- |
| ![防护设置](docs/images/protect.png) | ![病毒库](docs/images/virus.png) |
| 勒索防护与病毒防护分组开关，改动立即生效 | 特征数、行为规则、勒索后缀与家族分布，在线更新与本地导入 |

| 文件保险箱 | 高级设置 |
| --- | --- |
| ![文件保险箱](docs/images/vault.png) | ![高级设置](docs/images/settings.png) |
| 指定文件夹只允许白名单程序修改，其它程序一律拦截并还原 | 处置方式、定时查杀、自动补丁、监控目录与白名单等细节 |

### 安全日志

| 安全事件 | 攻击链路 |
| --- | --- |
| ![安全事件](docs/images/alerts.png) | ![攻击链路](docs/images/flow.png) |
| 按级别筛选、展开详情、标记处理与导出报告 | 同进程 / 父子进程 / 同源 IP / 时间相邻自动串成攻击链，链上直接处置 |

| 查杀记录 | 处置记录 |
| --- | --- |
| ![查杀记录](docs/images/scanlog.png) | ![处置记录](docs/images/response.png) |
| 每次查杀的方式、文件数、威胁数与耗时，处理后自动更新状态 | 自动处置与手动操作留痕，备份快照检查与家族识别 |

### 安全工具

| 安全体检 | 进程管理 |
| --- | --- |
| ![安全体检](docs/images/checks.png) | ![进程管理](docs/images/process.png) |
| 登录与开机记录、系统更新、主机基线与暴露面 | CPU / 内存 / 磁盘 / 网络 / 能耗多维排序，异常进程标红 |

| 网络连接 | 威胁情报 |
| --- | --- |
| ![网络连接](docs/images/network.png) | ![威胁情报](docs/images/intel.png) |
| 连向恶意地址的连接排在最前，一键封禁出站 | 多源 IOC 同步与本机中招排查 |

| 文件粉碎 | |
| --- | --- |
| ![文件粉碎](docs/images/shred.png) | |
| 拖进来即可粉碎隐私文件：随机覆盖、改名后删除，拒绝系统目录 | |

### 桌面小盾

![桌面小盾](docs/images/pet.png)

常驻桌面角落的小守卫，心情跟着防护状态走：巡逻 / 开心 / 担心 / 暴走 / 睡觉。身下三盏灯是摄像头、麦克风、屏幕录制，被占用时亮起，悬停可看是哪个程序在用。单击打开主界面，按住拖动，右键可快速查杀或隐藏；「防护设置 → 通知与更新」里可关闭。

### 实时大屏

右上角菜单进入，`Esc` 退出：事件吞吐、防护管线、关联流水线与实时事件

![实时大屏](docs/images/demo-bigscreen.gif)

> 以上截图全部来自演示模式（内置模拟数据，不执行真实处置），不含任何真实主机信息

## 核心能力

| 能力 | 说明 |
|---|---|
| **进程与执行链检测** | 伪装 Chrome 组件的 Temp 可执行文件、ProgramData 伪装目录、`w3wp → MSBuild` 异常执行链、macOS `/tmp` `/Users/Shared` `/Library/Caches` 可疑执行 |
| **活动监视与异常占用检测** | 按进程采集 CPU / 内存 / 线程 / 磁盘读写 / 网络收发 / 能耗 / GPU（macOS `libproc` + `nettop`；Windows PowerShell 性能计数器 best effort）；「活动监视」页支持搜索、表头排序、「仅看异常」筛选、Top 概览卡片、阈值高亮、点击进程查看详情 / 复制路径命令行 / 二次确认结束进程、导出 JSON；`--activity` 命令行两次采样输出实时速率；连续 2 个采样周期命中阈值触发异常告警（高 CPU、高内存、持续高磁盘写入疑似批量加密、高网络外发、高 GPU 疑似挖矿），最高为高危不自动处置 |
| **命令行规则** | 41 条 Windows + 13 条 macOS 内置外置规则，覆盖卷影删除、备份破坏、日志清除、Defender / 防火墙篡改、PowerShell 编码与下载执行、SIP / Gatekeeper / Time Machine 篡改等，支持 MITRE ATT&CK 技术与 Sigma 风格 `tags` 标注 |
| **蜜罐诱饵** | 每个监控目录部署 336 个诱饵（通用 36 个 + 中间件/ERP 主题 300 个，默认三目录约 1000+ 个）：覆盖数据库（MySQL / PostgreSQL / Oracle / SQL Server / MongoDB）、Redis、Kafka、ClickHouse、常用中间件（Elasticsearch / ZooKeeper / RabbitMQ / Nacos / etcd / MinIO / RocketMQ / Nginx）及金蝶（EAS / K3 / 云星空）、用友（U8 / NC / YonBIP）账套备份与配置文件，隐藏蜜罐盒内使用真实业务文件名；SHA-256 内容指纹校验 + Shannon 熵采样；「蜜罐访问与攻击溯源」按攻击者进程聚合画像（PID、命中次数、涉及分类、最近目标与命令行），自动映射攻击阶段与 ATT&CK 技术（数据破坏 T1486 / 凭据收集 T1552 / 诱饵探测 T1005），支持搜索/分类筛选时间线、导出溯源报告 JSON 及 `--canary-report [--json] [--top N]` 命令行分析；「蜜罐诱饵」页面支持分类筛选、分页、搜索、双击复制路径并一键重新部署 |
| **进程级勒索行为评分** | 按进程（PID）在 120 秒窗口内累积证据，**内容证据**（文件格式魔数被破坏且内容随机、文本类型被随机化、勒索信关键词、诱饵篡改；对 LockBit 3.0 / BlackCat 等只加密文件头或条带式**间歇加密**，按文件头 4KB 熵、头部字节随机度与文本中混入的异常控制字符识别，告警注明间歇加密文件数）与**行为证据**（批量改为统一陌生后缀、写出新文件后删除原文件、跨目录写入、批量删除、已知勒索后缀）同时成立才判定勒索——不依赖后缀列表即可发现未知家族，解压 / 构建 / 7z 加密等正常批量操作不误报；判定后**先冻结根进程、再实时枚举并冻结全部后代**（配置为结束时在整棵树冻结后再结束，防止子进程变孤儿逃逸）；会话级系统进程（explorer / launchd / services 等）绝不整棵冻结；文件共享服务不处置，改为提示取消共享。文件事件不带 PID 时按进程累计磁盘写入差分归因（macOS `proc_pid_rusage` / Windows `GetProcessIoCounters`），多个同父 worker 并行加密时归因到父进程组，仅高置信度归因作为处置依据；归因按各进程**安静期平时写入速率**扣除基线、只比较超额写入并从事件开始累计，已在运行的进程须连续两次采样指向同一目标，虚拟机 / 数据库等常驻写入者不会被误认为加密进程，推断归因指向操作系统组件时不点名、不处置；原生 ESF helper 回传带精确 PID 的文件写事件；Windows 以管理员运行时自动订阅 `Microsoft-Windows-Kernel-File` ETW，免驱动获得带精确 PID 的文件写入 / 改名 / 删除事件（CI 在 GitHub Windows runner 上真实演练：加密进程 5/160 文件后被精确归因并挂起）。删卷影 / 关防护 / 清日志等命令行规则命中作为该进程树的**前兆证据**，加速确认但不能单独定性。首次可疑即自动创建**保护性快照**（macOS APFS 本地快照 / Windows 卷影副本，30 分钟节流）。**自动回滚**：防护开启时定期打**基线快照**（`baseline_snapshot_minutes`，macOS 默认 60 分钟、Windows 240 分钟），引擎为每个进程记录被它加密的文件（原路径 / 当前路径 / 加密时间）；进程冻结成功后为每个文件选**早于加密时间的最新快照**，校验快照版本未被破坏后还原（macOS 以 root 只读挂载 APFS 快照，Windows 经 `\\?\GLOBALROOT` 读取卷影副本），被加密的版本改名保留为 `.rg-encrypted`，用户已重建的同名文件不覆盖，无可用快照的文件如实列出（`auto_rollback` 可关闭）。推断归因在处置前须确认候选进程**以写入方式打开着受害目录中的文件**（macOS libproc 句柄枚举），写盘量最大的进程未写受害文件时改为处置真正的写入者，都未确认则不点名、不处置 |
| **行为场景引擎** | CrowdSec 风格 leaky bucket：全局 10 秒突发、目录级批量重命名 / 删除，distinct 去重 + blackhole 冷却，降低单文件反复写入误报 |
| **事件流向关联** | 按同 PID（2 小时）、父子 / 同进程树（1 小时）、同源 IP（30 分钟）、文件事件（60 秒）自动成链，贝塞尔箭头 + 流动光点展示攻击路径；每条链路提供快捷操作：展开详情（全部节点 / PID / 路径）、定位进程（跳转活动监视并选中 PID）、结束进程、取消共享（移除匹配网络共享点 / 停止 SMB 文件共享服务）、打开位置（Finder / 资源管理器定位） |
| **持久化监控** | Windows 7045 新服务事件、服务可疑路径、`schtasks /create`；macOS LaunchAgents / LaunchDaemons plist 深度分析（`Label` / 启动目标 / 参数 / `RunAtLoad` / 代码签名），启动目标落在临时目录、共享目录、缓存目录或本身是脚本时升级为严重告警；目录变更实时监听 |
| **勒索现场（真实应急界面）** | 检测到严重勒索告警（T1486 / 蜜罐 / 批量改名）时自动进入全屏现场：真实进程与镜像、真实 ATT&CK、真实外联 IP、真实文件路径证据、实时事件速率与生效封禁数；告警未携带 PID 时按文本 PID、最近文件命中与危险进程列表自动归因，并展示进程名 / 镜像路径 / 归因来源；`FROZEN · SIGSTOP` 标记直接读内核挂起状态，按钮可当场挂起 / 恢复 / 结束进程、封禁 C2、进入应急处置、二次确认「隔离并清除」或解除现场 |
| **进程挂起与恢复** | 选中进程一键 `SIGSTOP` 冻结（可逆止损，保留内存现场），`SIGCONT` 恢复；挂起状态直接读内核 `PROC_PIDTBSDINFO`，不依赖本地缓存；执行前校验进程镜像防 PID 复用；自动处置支持「优先挂起」并与「自动结束」互斥；macOS 挂起后确认内核 SSTOP，并通过 `PROC_PIDLISTTHREADS` / `PROC_PIDTHREADINFO` 逐线程检查是否存在 D 不可中断线程，存在 D 或内核状态未确认时明确警示，不把「信号已发送」当作「加密已停止」 |
| **保险箱与业务托管** | 保险箱把金蝶云 / Redis / 数据库等业务目录变成「只允许白名单进程写入」：白名单内进程正常读写，其它进程一写入即产生严重告警（ATT&CK T1565）；未授权写入会先冻结攻击进程（优先挂起，自动结束后备）再从保险箱可信副本回滚文件，即使加密已经发生也能还原；接入 ESF AUTH 后由内核直接拒绝；「保险箱」页支持多目录、进程白名单、金蝶云星空 / Redis / MySQL / PostgreSQL 模板一键添加，托管业务由本程序拉起 / 停止并在异常退出后 5 秒退避自动重启，运行状态实时回显；未授权的公开版只展示入口与配置，不执行拦截与托管 |
| **插件授权分级** | 免费基础版包含完整实时监控、行为检测、蜜罐诱饵、自动处置、取证与审计；保险箱（vault）、业务托管（business）、集群管控（cluster）、无人值守升级（unattended）按 Ed25519 授权码模块解锁，`--gen-license --modules vault,business` 签发，企业版默认包含全部模块；设置页展示每个插件「已授权 / 需激活码」，未授权模块可见可配但不生效 |
| **安全沙箱验证** | `--sandbox [--json]` 在系统临时目录创建独立样本并启动真实文件监控线程，依次验证诱饵布防、诱饵篡改、批量改名加密、高熵写入、告警产生、文件拦截决策、白名单归因、保险箱副本回滚、真实子进程挂起 / 恢复 / 结束与保活注册，输出十一阶段 pass / fail / skip 报告；全程不触碰真实文件与真实进程，可直接用于验收与交付自证 |
| **首次启动引导** | 5 步自动切页的引导浮层（总览 / 蜜罐 / 告警 / 活动监视 / 设置），完成或跳过后写入配置不再弹出，可在设置页重新查看 |
| **安全自检 / 漏洞预警** | Wazuh SCA 风格外置策略（`rules/posture/policy.yaml`，40 项，带 ATT&CK 编号）：系统补丁、SMBv1 / RDP / WinRM 暴露、防火墙与磁盘加密；Defender 实时防护 / 防篡改 / 被加入的危险排除项；镜像劫持、Winlogon 篡改、计划任务 / Run 启动项 / WMI 永久订阅中的编码与下载执行命令；LSA 保护、WDigest 明文、自动登录明文密码、访客账户；hosts 劫持、系统代理 / DNS 劫持、私自信任的根证书、浏览器非商店扩展；macOS 键盘监听（ReiKey）、sudoers 免密、root SSH 公钥与强制命令后门、远程共享服务 |
| **自动打补丁** | 安全自检页支持「扫描可用更新」与「立即打补丁」；开启自动打补丁后按 1–168 小时周期在后台安装系统更新（macOS `softwareupdate --install --all --agree-to-license`，Windows Update COM 接口），需管理员 / root 权限；部分更新需重启生效，失败生成补丁管理告警并写入审计日志；CLI `--patch-scan [--json]` / `--patch-install [--json]` |
| **在线升级与 hook** | 升级规则由 Ed25519 签名清单 `RGUP1.<载荷>.<签名>` 承载：通道（stable / beta）、最低版本、强制升级、灰度百分比、机器码 / 授权码编号定向发放、必须已激活授权、清单有效期；「防护设置 → 版本与在线升级」展示检查结果与阶段条，签名清单开放的更新可应用内一键升级：HTTPS Range 断点续传（分片与 URL / SHA256 绑定，换版本即丢弃）、边下边算 SHA256、校验通过才请求管理员权限覆盖安装，安装完成可一键重启；升级前 / 升级后 hook 只读取本地配置（必须为已存在的本地脚本绝对路径），注入 `RG_STAGE` / `RG_FROM` / `RG_TO` / `RG_ASSET` / `RG_PLATFORM` / `RG_INSTALLED`，失败或超时可直接在界面看到原因，损坏的缓存分片会自动清理，也可手动「清理下载缓存」；公共 GitHub Release 缺少验签与校验值时只跳转下载页，不参与自动安装；发现更新 / 开始自动升级 / 升级完成都会按已配置的钉钉或企业微信通道主动推送（复用通知总开关），同时开启「自动安装」与「安装完成后自动重启」即全程无人值守升级 |
| **启动与后台性能优化** | 窗口首帧优先绘制：首轮采集错峰延迟 1.5 秒、威胁情报自动同步延迟 12 秒、蜜罐部署延迟 800 毫秒并分片写入；全放行代码签名策略跳过逐进程 `codesign`；进程文件哈希改为后台慢速预热队列（每文件间隔 120ms，用户 / 临时路径优先），检测热路径只读缓存；macOS launchd plist 扫描 30 秒 TTL 缓存；本机 `--check` 单轮采集+检测由约 9.8 秒降至约 0.9 秒 |
| **本地病毒库** | 哈希特征（SHA-256 → 家族 / 严重级别 / 标签）、文本规则（命令行 / 路径 / 进程名，`*` `?` 通配 + ATT&CK）、勒索后缀三类内容；内置近一年公开情报的 4300+ 真实样本哈希、12 条规则与 47 个后缀（编译期打包，离线可用）；「病毒库」页支持在线拉取（CSV / JSON / YAML 自动识别，多 URL 合并）、本地导入、从威胁情报同步哈希，以及填 MalwareBazaar 免费 Auth-Key 一键拉取全量库；「扫描进程」比对运行中进程的可执行文件哈希与文本规则，高危命中写入告警中心（按 `virus:<类型>:<目标>` 去重） |
| **云端威胁情报** | 内置 MalwareBazaar / ThreatFox / URLhaus / TweetFeed / ThreatFeeds.io 五源订阅 + 自定义订阅，按间隔自动刷新；解析存储 IP / 域名 / URL / SHA-256，检测规则接入 IP（网络连接）与 SHA-256（进程可执行文件）匹配，命中生成严重告警并触发钉钉 / 企业微信通知；支持 VirusTotal / AbuseIPDB 在线信誉查询与 12 小时 TTL 缓存；「威胁情报」页面展示每个聚合源的逐子源成功 / 失败明细（ThreatFeeds.io 28 个免费源全部可查失败原因）、支持按类型与关键字搜索复制 IOC，并支持「排查本机是否中招」比对活跃连接、进程命令行、进程文件哈希、已有告警与蜜罐命中，输出结构化线索报告（CLI `--intel-check [--json]`） |
| **macOS 代码签名策略** | Santa 风格规则（`binary` / `certificate` / `team_id` / `signing_id` / `cdhash` / `identifier`），支持白名单默认拒绝、通配符与规则级 `paths` / `exclude_paths` 路径作用域；优先级 `binary` > `certificate` > `team_id` > `signing_id` > `cdhash` > `identifier` |
| **告警降噪** | 批量改名 / 删除需命中加密后缀、高熵、诱饵或危险进程才升级为严重；低熵 `.enc`、备份同步 / 压缩 / 构建 / 加密工具触碰诱饵、安装器从 Temp 运行与创建服务 / 启动项、7045 服务安装与非可疑 plist 变更均自动降级；首次采集只建立基线；浏览器 / 系统更新 / 云同步外联不因情报 IP 误报；Finder / Explorer 与终端 / IDE 启动的临时构建产物降级；`xattr`、`do shell script`、编码 PowerShell、`curl\|sh` 与安装器计划任务降级；保险箱未归因写入不再挂起进程；同类通知 120 秒节流；未启用 ESF / minifilter 时缺失 helper 或驱动只显示灰色状态，不产生告警 |
| **应急处置（中毒后清除）** | 「响应记录」页一键处置：结束危险进程 → 隔离恶意可执行文件（复制到隔离区并记录 SHA-256 / 原始路径，可恢复或永久删除）→ 停用 launchd / Windows 服务自启动 → 回滚保险箱可信副本；执行前可预演，关键系统进程与系统目录自动跳过，演示模式 / 防护暂停 / 只读模式拒绝执行；CLI `--remediate [--dry-run] [--json]` |
| **ESF 事件流与 AUTH 决策** | `--esf-feed` 接入外部已授权 ESF 客户端 JSONL 事件流（`exec` 含事件签名 / `mmap` / `close(modified)` / `mount` / `unmount` / `fork` / `exit` / `rename` / `write` / `unlink` / `auth_*`）；`--esf-response` 返回 `allow` / `deny` 文件操作与 `auth_exec` 执行拦截决策；fork/exit 维护进程链并在告警中展示，设置页展示 ESF 事件流统计 |
| **ESF 内核拦截（macOS）** | 随包分发的 `RansomGuardESF`（Swift + EndpointSecurity）订阅 `AUTH_OPEN` 写模式 / `AUTH_CREATE` / `AUTH_TRUNCATE` / `AUTH_RENAME` / `AUTH_UNLINK`，按保险箱目录、进程白名单、诱饵特征与勒索后缀在**内核态直接返回 deny**；helper 读取数据目录 `esf_policy.json`，以 NDJSON 回传连接状态与拦截事件（告警分类「保险箱」，ATT&CK T1486），「防护设置」页展示 helper 路径 / entitlement / 运行状态并支持一键启停；helper 需 Apple 特批 entitlement 且以 root 运行，缺失时保留轮询监控兜底；CLI `--esf-native [--json] [--seconds N]` 前台探活与事件流诊断，`--esf-status [--json]` 输出平台 / helper / entitlement / 运行状态 |
| **Windows minifilter（骨架）** | `drivers/windows/RansomGuardMinifilter` 提供 WDK 驱动骨架：`IRP_MJ_CREATE` 写/删除与 `IRP_MJ_SET_INFORMATION` 改名/删除/截断预处理，按注册表策略（保险箱目录 / 进程白名单 / 诱饵前缀 / 勒索后缀）返回 `STATUS_ACCESS_DENIED`，并通过通信端口上报拦截事件；用户态 `platform/win/minifilter.rs` 通过 `FilterConnectCommunicationPort` / `FilterSendMessage` / `FilterGetMessage` 接入通信端口，实时接收 `RG_EVENT` 转成告警（分类「文件」，ATT&CK T1486）并写入审计日志，每 60 秒自动下发策略重载，驱动未加载时后台等待并自动重连；`install-minifilter.ps1` 从 `config.json` 下发策略、以开机自动加载方式注册服务并 `fltmc load`，`install-windows.ps1` 检测到已签名 `.sys` 时自动安装、`uninstall-windows.ps1` 自动卸载；驱动需自行用 WDK 构建并完成 Microsoft 驱动签名，未安装时由轮询监控兜底 |
| **SQLite 事件存储** | 可选开启（默认）：告警、确认状态与自动处置结果写入 `events.db`（WAL 模式），重启后恢复最近告警并延续编号，按保留天数（默认 30 天，可配 1–365）启动与手动清理过期事件，数据库异常自动回退内存并提示状态 |
| **主题色开关** | 内置深空蓝（默认）/ 极光青 / 暗夜紫 / 暖阳琥珀 / 深渊红 / 浅色明亮 6 套配色，设置页主题卡片与顶栏快捷按钮即时切换，保存后持久化到配置 |
| **进程内存扫描** | Windows `ReadProcessMemory` / macOS `mach_vm_read_overwrite` 双编码（ASCII + UTF-16LE）扫描，取证转储同样适用 |
| **自动取证** | 严重告警与「勒索 / 注入 / 凭据」类可疑高危行为在自动处置**之前**落盘快照：Windows `MiniDumpWriteDump` 完整进程内存，macOS `sample` 调用栈，生成带 SHA-256 的 `case.json` 案件清单 |
| **内存密钥提取** | 转储后自动扫描加密密钥并推算算法：按 aeskeyfind / CryKeX 思路用 AES 11/13/15 轮密钥扩展逐字节反推原始密钥、识别 ChaCha20 / Salsa20 sigma 常量、按 ASN.1 DER / PEM 结构定位 RSA 私钥、用 SM4 FK 常量判断国密实现；结果写入 `keys.json`，响应记录页默认打码展示、可显示 / 复制 / 导出 JSON，支持重启后「重新扫描取证转储」追溯历史案件，进程行为页可对指定 PID 一键「内存取证」 |
| **进程画像研判** | 「进程行为」采集完成后自动落盘 `behavior/pid-<PID>-<时间>.json`（血缘、句柄、dylib、监听端口、连接、签名与 SHA-256、quarantine、相关告警与 ESF 时间线），并按规则给出可复核结论：从临时 / 下载 / 共享目录运行、带下载隔离属性且签名无效或 ad-hoc（高危，同时写入告警并入风险分）、从可疑目录加载 dylib、监听所有网卡、命令行含 base64 解码或管道交给 sh / bash 执行 / osascript -e；界面新增「画像研判」卡片，未命中时明确显示无结论 |
| **密钥试解与多轮解密验证** | 拿到密钥后自动对监控目录 / 蜜罐目录下的高熵密文做**真实解密验证**，不靠后缀猜算法：AES-128/192/256 × ECB/CBC/CTR/CFB/OFB（含 BE/LE 计数器与「头 16 字节存 IV」布局）、ChaCha20（8/12 字节 nonce、计数器 0/1）、RC4（含 drop）与重复密钥 XOR；命中明文魔数后继续校验结构字段（ZIP 方法 / 文件名长度与可打印名、PDF 版本行 + 对象 + 字典、PNG IHDR 宽高、SQLite 页大小、OLE2 扇区位移等），只解对首个分组的假链会被拒绝；多轮加密迭代加深：默认 3 层，未命中时对少量候选展开到 5–7 层（1 把密钥可穷尽 7 层，2 把约 5 层，组合超预算会显式标注「未穷尽」），结果写 `recovery.json`，界面可看链路（如 `AES-256-CBC → AES-256-CTR → AES-256-ECB`）、打开明文预览与一键整文件解密 |
| **批量解密（多线程）** | 复用最近一次验证成功的解密链，跳过再次搜索，按文件 round-robin 分片并行解出整批候选密文（线程数 = CPU 并行度，上限 8）；输出名带序号前缀避免重名覆盖，单文件失败不中断整批，统计与错误清单写入 `batch.json` |
| **关机后（无内存）恢复** | 关机、蓝屏重启或勒索进程已退出时，自动探测磁盘上残留的内存载体：Windows `hiberfil.sys` / `pagefile.sys` / `swapfile.sys` / `MEMORY.DMP` / `Minidump\*.dmp` / `%LOCALAPPDATA%\CrashDumps\*.dmp`，macOS `/var/vm/sleepimage` 与 `/var/vm/swapfile*`；只读流式扫描（单文件 2 GiB、单次总量 4 GiB 上限），命中密钥后直接进入试解验证链路；报告 `offline/report.json` 逐条写明路径、体积、是否可读、实际扫描字节与未命中原因，权限不足 / 不存在 / 为空都显式记录而非静默跳过 |
| **已知明文 / keystream 复用** | 用同一文件的历史明文 + 当前密文推导 `keystream = 明文 XOR 密文`，自动尝试 0/16/12/8/24/32 字节头部偏移，检查同目录其它密文是否复用同一 keystream（CTR / OFB / RC4 / 重复密钥 XOR 自动识别周期并循环应用），命中即整批解出到 `keystream/recovered`；同时给出 ECB 16 字节块重复率与首块（IV）复用线索，报告写 `keystream/report.json`，命令行 `--keystream --plain <明文> --cipher <密文>`，界面在响应记录页直接填入两条路径即可 |
| **家族识别与解密器匹配** | 按加密后缀 + 勒索信文件名 + 勒索信正文片段匹配内置家族库（STOP/Djvu、LockBit、BlackCat、Hive、Conti、Phobos、Ryuk、WannaCry、REvil），每条候选带得分与可复核证据，并给出「公开解密器 / 执法密钥库 / 只能靠备份」的现实结论；一键打包待提交样本（勒索信 + 每文件 512 KiB 头部 + `manifest.json` + Crypto Sheriff 提交说明），报告写 `families/report.json`，命令行 `--family [--dir 目录] [--package]` |
| **备份与快照检查** | 解密前先找更稳的还原路径：macOS 调用 `tmutil listlocalsnapshots /` 枚举 Time Machine 本地快照，Windows 通过 `Get-CimInstance Win32_ShadowCopy` 枚举卷影副本（「以前的版本」数据源），并检测 iCloud Drive / OneDrive / Dropbox / 坚果云 / Google Drive 同步目录与版本历史入口；只读检查，命令失败或无权限把原因写进报告，结论按「快照 → 云版本历史 → 外部备份」排序，报告写 `backups/report.json`，命令行 `--backup-check` |
| **C3RB3R / .L0CK3D 应急恢复** | 参考 `soimy/c3rb3r-rescue` 实现 `.L0CK3D` 尾部格式检查与严格副本解密：解析末尾 588 字节（48 字节 AES-256-CBC 包裹记录、会话标记、模式、分段参数、加密模式与原文件大小），支持全文件 `0x24` / 分段 `0x25` / 前 1 MiB `0x26` 三种加密区间与 ChaCha8（8 轮、8 字节 nonce、64 位 counter、5 MiB 调用上限与尾部丢弃语义）；拒绝 `0x21` 诱饵随机材料、追加 / 截断尾部、未知模式 / 保留字节、符号链接、硬链接、副本根目录外路径与已有输出；48 字节主材料（IV16 + AES-key32）解开文件 key / nonce 后流式解密到独占新建输出（0600），逐字节 SHA-256 收据，提供已知原件 SHA-256 时做完整比对，失败仅清理本次新建输出；命令行 `--rescue-inspect` / `--rescue-decrypt` |
| **C3RB3R 内存候选与固定指示器** | 从已保存的进程转储 / RAM 副本提取两类候选：AES-256 密钥扩展命中后向前取 16 字节组成 48 字节 master 主材料（可作 `--master-file`）、`expand 32-byte k` 后双份 key / nonce 的 ChaCha8 状态结构；原始密钥只写入 0600 / 0400 私有文件，报告与界面仅展示打码值；固定攻击指示器扫描覆盖 `PLUGIN_VALUE_END` / `PLUGIN_VALUE_START` / `LD_PRELOAD` / `LD_DEBUG_OUTPUT` / `synotgkk` / `synotade` / `l0ck.enc` / `libgld` / `qnetd` / `xdy5`，有界命中与上下文写私有报告，不解码不执行；命令行 `--rescue-scan` / `--rescue-indicators` |
| **证据封存与校验** | 把静止证据目录复制到独立新目录，符号链接与特殊文件只记元数据不跟随 / 不复制，逐文件复制前后核对设备 / inode / 大小 / mtime / ctime 并读回目标重算 SHA-256，最后写入 `SEAL.json` 与 `SEAL.sha256`（0400 清单、0500 目录）， `--verify-seal` 复核清单摘要并逐文件重算；命令行 `--seal-evidence` / `--verify-seal` |
| **DLL 劫持 / proxy 检测** | 手写 PE 解析、不引新依赖：读 DOS 头（`e_lfanew`）、`PE\0\0` 签名、COFF 与可选头（PE32 / PE32+）、节表与导出表，把「导出地址落在导出目录范围内」的条目识别为转发（forwarder）并读出 `DLL.Func` 目标；两类确凿迹象才判定：与系统 DLL 同名却不在 System32 / SysWOW64（高危）、导出 ≥4 且转发占比 ≥80% 的 proxy DLL（全部转发到系统 DLL 时升级为高危）；静态扫描临时目录 / AppData / 下载 / 启动目录 + 监控目录，Windows 上对前 10 条命中补查 Authenticode 签名，未校验时 `signed` 为 `null` 并写明原因；文件监控发现新 DLL 落盘时即时判定并告警（仅 Windows，T1574.001），报告写 `dllhijack/report.json`，命令行 `--dll-hijack [--dir 目录]` |
| **登录与开机审计** | 用系统事实源回答「谁在什么时间登录过、机器何时启动」：macOS 用 `sysctl kern.boottime` 取开机时刻并算运行时长、`who` 取在线会话、`last -20` 取登录与开关机（重启 / 关机 / crash）记录、`log show --last 24h` 统计失败认证；Windows 用 PowerShell 取 `LastBootUpTime`、`query user` 取在线会话、安全日志 4625 统计失败登录（需管理员，取不到时输出 `null` 并写明原因）；结果写 `security-audit/report.json`，安全自检页「登录与开机审计」卡片一键采集，命令行 `--security-audit [--json]` |
| **蜜罐溯源定位** | 攻击画像与时间线记录攻击进程 PID、命令行、操作类型、命中时间与诱饵分类，命中行支持「定位」直接跳转活动监视选中该进程，继续挂起 / 结束 / 取证 |
| **凭据窃取检测** | 对标 Defender ASR「阻止从 LSASS 窃取凭据」与 macOS 窃密木马公开 IOC，多特征同时出现才判定：转储 lsass（comsvcs MiniDump / procdump）、mimikatz 指令、导出 SAM / NTDS 密码库；osascript 伪造系统密码框、dscl 静默验证密码、导出钥匙串与浏览器加密钥匙；非浏览器程序复制浏览器密码库 / Cookie |
| **摄像头 / 麦克风 / 录屏防护** | 对标火绒摄像头保护、卡巴斯基网络摄像头保护、Objective-See OverSight：程序刚开始使用摄像头、麦克风或录屏时提示。常见会议 / 浏览器 / 截图软件只记日志；没有签名标识或从临时 / 下载目录运行的程序报高危；远控软件录屏单独提示（勒索团伙常借远控入场）。macOS 实时读取系统传感器指示灯日志，Windows 读取「隐私」使用记录 |
| **恶意域名行为监测** | 对标 Defender 网络保护、火绒恶意网址拦截，不依赖黑名单：同一进程短时间内大量查询随机形态且不存在的域名，判为 DGA 域名生成（恶意软件寻找控制服务器）；同一主域名下大量编码形态的长子域名，判为 DNS 隧道外传。CDN / 云厂商哈希子域名不参与判定。Windows 读取系统 DNS 客户端日志，告警带发起查询的进程；macOS 系统日志对域名脱敏，暂不支持 |
| **挖矿木马检测** | 对标火绒挖矿木马查杀：命令行里的 stratum 矿池地址、XMRig 类挖矿参数、知名矿池域名；持续高 CPU（≥ 60%）且连接矿池常用端口的进程；GPU 持续高占用 |
| **远程登录爆破防护** | 对标火绒「远程登录防护」与 Fail2ban：每分钟按来源 IP 聚合远程桌面 / SMB（Windows 安全日志 4624 / 4625）与 SSH（macOS 开启远程登录时读 sshd 日志）的登录结果；5 分钟内失败 ≥ 10 次告警，≥ 30 次、换 ≥ 5 个账户（密码喷洒）或爆破后登录成功判严重，开启「自动封禁 IP」时按 TTL 封禁来源；本机回环不计 |
| **外发通知** | 高危 / 严重告警（含威胁情报命中）异步推送钉钉 / 企业微信 Markdown 机器人，可选推送情报同步新增摘要，设置页支持模板本地预览与测试消息 |
| **自动处置** | 仅严重告警：结束进程（Windows `taskkill /F /T`、macOS `kill -9`）与封禁出站 IP（`netsh advfirewall` / `route -blackhole`），Decision + Bouncer TTL 到期自动解除 |
| **审计哈希链** | 告警、处置、配置变更写入 `audit.log`，每行携带覆盖上一行哈希的 SHA-256 链，`--verify-audit` 离线校验篡改、删除与重排 |
| **分布式集群（P8b）** | Agent 出站长连接与 SQLite outbox 离线补传、Master PostgreSQL 持久化与内存回退、策略版本发布 / 回滚 / 漂移、Hunt 任务分发与分块结果聚合、远程处置命令审批 / TTL / 本地护栏、Master 审计哈希链、Control 无状态 HTTP/SSE 边缘（多副本）与远程集群控制台 |
| **集群安全与留存（P8c）** | 内部 gRPC mTLS（证书 CN 绑定 Agent、Control 证书隔离、吊销列表与证书热加载）、Control HTTPS 监听、RBAC 查看/操作/审批/管理分离、OIDC（RS256/ES256/EdDSA + JWKS/Discovery）与主体透传审计、Master 分类保留策略、审计锚点续链与 `audit_anchor` 持久化 |

## 界面

顶部四个模块，每个模块下是二级页签；同一个操作只有一个入口，页面只由公共组件（`src/ui/kit`）拼装：

- **首页**：防护状态主卡（安全 / 有风险 / 遭受攻击）、快速 / 全盘 / 自定义查杀、查杀进度与结果处理、防护项开关、最近动态与防护数据
- **防护中心**：防护设置 · 病毒库 · 文件保险箱 · 诱饵文件 · 高级设置
- **安全日志**：安全事件 · 查杀记录 · 隔离区 · 攻击链路 · 处置记录
- **安全工具**：安全体检 · 进程管理 · 行为分析 · 网络连接 · 威胁情报 · 文件粉碎
- **勒索现场**：检测到勒索行为时全屏接管，冻结 / 结束进程、封禁 C2、隔离清除与确认解除都在一屏完成
- **实时大屏**：右上角菜单进入，深色指挥台布局，`Esc` 退出
- **安全密码**：设置后，关闭防护、退出程序、修改设置等操作需要验证

配色：冷灰底 + 纯白卡片 + 石板灰文字，品牌橙只用于主操作与选中态；绿 / 琥珀 / 红分别表示安全 / 风险 / 攻击。另有深色「石墨」主题，右上角一键切换

## 架构总览

```mermaid
flowchart LR
  subgraph 采集层
    P[进程 / 命令行]
    N[TCP 连接]
    S[服务 / 7045 / launchd]
    F[文件事件 / 蜜罐]
    B[主机基线与 IOC]
    E[ESF 外部事件流]
  end

  subgraph 检测与关联
    R[外置规则引擎<br/>rules/*.yaml]
    SC[Leaky Bucket 场景]
    SIG[代码签名策略]
    INTEL[威胁情报 IOC / 在线信誉]
    CORR[事件关联 build_chains]
  end

  subgraph 响应与输出
    FOR[自动内存取证]
    RESP[自动处置<br/>Kill / Block TTL]
    NOTI[钉钉 / 企微通知]
    AUDIT[审计哈希链]
    UI[egui 控制台 / 实时大屏]
  end

  P & N & S & F & E --> R
  P & N & S & F --> SC
  P & E --> SIG
  N --> INTEL
  R & SC & SIG & INTEL --> CORR
  CORR --> UI
  R --> FOR & RESP & NOTI & AUDIT
  RESP --> AUDIT
```

## 快速开始

### 环境要求

- Rust stable（[rustup.rs](https://rustup.rs/)）
- **Windows**：Visual Studio Build Tools（勾选「使用 C++ 的桌面开发」）；发布包自带 Mesa llvmpipe 软件 OpenGL，兼容无 OpenGL 2.0 的虚拟机 / 远程桌面
- **macOS**：Xcode Command Line Tools

### 从源码构建

```bash
git clone <repo-url> ransom-guard
cd ransom-guard
cargo build --release --bins
```

产物位于 `target/release/`：

| 可执行文件 | 用途 |
|---|---|
| `ransom-guard` | 主程序（GUI / `--daemon` 守护 / CLI 诊断 / `--mode panel` 远程面板 / `--mode agent` 端侧守护 / `--mode tunnel-edge` 隧道边缘） |
| `ransom-guard-master` / `ransom-guard-control` | 集群角色 |
| `ransom-guard-demo-cluster` | 一键集群演练 |
| `ransom-guard-setup` | 图形化安装向导 |

交叉编译 Windows：

```bash
cargo xwin build --release --target x86_64-pc-windows-msvc --bins
```

### 先看效果

```bash
# 演示模式：内置模拟攻击链，不执行任何真实处置（推荐先跑这个）
./target/release/ransom-guard --demo

# 只读体检：采集并检测一次，打印风险分与告警
./target/release/ransom-guard --check

# 审计日志哈希链校验
./target/release/ransom-guard --verify-audit
```

发布包位于 `dist/`：

- `dist/RansomGuard-0.2.0-Windows-x64.zip` —— 含 `ransom-guard.exe`、`ransom-guard-setup.exe`、规则与安装脚本
- `dist/RansomGuard-0.2.0-macOS-arm64.zip` —— 含 `Ransom Guard.app`、`Ransom Guard Installer.app` 与集群组件（Apple Silicon）
- `dist/RansomGuard-0.2.0-macOS-x64.zip` —— 同上，Intel Mac 版本

三平台一条命令重打包：`bash scripts/package-release.sh`（macOS arm64 / macOS x64 / Windows x64 交叉编译并生成 zip）

## 安装与后台保活

### 图形化安装向导

- **Windows**：运行 `ransom-guard-setup.exe` → 选择安装位置与开机自启 → 开始安装
- **macOS**：双击 `Ransom Guard Installer.app` → 按向导安装到 `/Applications/Ransom Guard.app`（弹出管理员密码框）
- 向导后台调用下面的安装脚本，并实时显示进度与日志

### 命令行安装脚本

- **Windows**：运行 `install-windows.cmd`（或管理员 PowerShell 执行 `install-windows.ps1`），安装到 `C:\Program Files\RansomGuard`，注册 SYSTEM 计划任务 `RansomGuard`（`--watchdog --daemon`，失败重启）并创建开始菜单快捷方式
- **macOS**：执行 `install-macos.sh`，安装到 `/Applications/Ransom Guard.app`，注册 `/Library/LaunchDaemons/com.kamalyes.ransom-guard.plist`（`KeepAlive=true`，`--watchdog --daemon`）

> 后台守护的开机自启由安装脚本注册，升级覆盖安装会重新写入并立即拉起，所以升级后依旧开机即自启；桌面界面另由「登录后自动打开界面」控制（默认开启，macOS 写 `~/Library/LaunchAgents/com.kamalyes.ransom-guard.gui.plist`，Windows 写 `HKCU\...\Run`），应用内升级结束后也会延时自动拉起界面

卸载脚本：`uninstall-windows.ps1` / `uninstall-macos.sh`（卸载默认保留配置与取证数据，`-PurgeData` / `--purge` 可一并清理）

### 自我防护与卸载授权

- **macOS**：安装脚本对 `/Applications/Ransom Guard.app` 与 `/Library/LaunchDaemons/com.kamalyes.ransom-guard.plist` 施加 `chflags schg` 不可变标记；运行期守护线程每 15 秒检查并恢复，其它应用直接删除 / 移动到废纸篓 / 覆盖文件都会被系统拒绝
- **Windows**：安装脚本与运行期守护对 `C:\Program Files\RansomGuard` 递归添加 `icacls` 拒绝删除 / 删除子项 / 改 ACL 的 deny ACE，并配合 SYSTEM 计划任务与 watchdog 自动恢复
- **授权码**：采用离线 Ed25519 签名 `RG1.<载荷>.<签名>`，绑定本机机器码并支持版本与有效期；在「防护设置 → 自我防护与授权激活」查看机器码并激活授权
- **关闭防护 / 卸载**：关闭自我防护开关或执行 `uninstall-windows.ps1` / `uninstall-macos.sh` 时均需输入绑定本机的有效授权码，校验通过后自动解除不可变标记 / deny ACL 再卸载；卸载授权可设置 `--kind uninstall`

```bash
# 首次签发前生成密钥对（私钥务必离线妥善保管，不要随安装包分发）
ransom-guard --license-keygen /path/to/license-private-key.txt
# 将输出的公钥写入构建环境后重新构建：RANSOM_GUARD_LICENSE_PUBKEY_HEX=<公钥十六进制>

# 查看本机机器码 / 为用户签发授权码
ransom-guard --machine-code
ransom-guard --gen-license --machine <机器码> --key-file /path/to/license-private-key.txt \
  --kind license --edition pro --days 365 --holder "客户名称"
ransom-guard --gen-license --machine <机器码> --key-file /path/to/license-private-key.txt \
  --kind uninstall --days 0

# 单独校验授权码（卸载脚本内部也会调用）
ransom-guard --verify-auth-code "RG1.xxx.xxx"
```

> 后台守护通过 `--watchdog` 子进程 + 计划任务 / launchd 实现异常退出自动拉起；自我防护可阻止常规删除 / 卸载 / 篡改，但不等同于签名内核驱动，持有系统最高权限的恶意管理员仍可能强制解除，生产环境请结合最小权限与磁盘加密使用

## CLI 一览

| 参数 | 说明 |
|---|---|
| 无参数 | 启动 GUI 主界面（单实例锁 `ransom-guard.lock` + 界面锁 `ui.lock`） |
| `--demo` | 演示模式：使用内置模拟快照，不启用文件监控、不执行真实处置、不写审计日志 |
| `--check` | 只读体检：打印平台 / 风险 / 告警 / 进程 / 连接 / 活动指标 Top 5 / 自检结果，采集失败退出码 1 |
| `--sandbox [--json]` | 安全沙箱：在独立临时目录真实跑「诱饵布防 → 诱饵篡改 → 批量改名加密 → 高熵写入 → 告警 → 文件拦截决策 → 白名单归因 → 保险箱副本回滚 → 挂起 / 恢复 / 结束测试子进程 → 保活自愈」全链路，输出十一阶段通过 / 失败报告；不触碰任何真实文件与真实进程 |
| `--activity [--json] [--top N]` | 只读活动监视：间隔 1 秒两次采样计算 CPU / 磁盘 / 网络实时速率，按 CPU 降序打印 Top N（默认 20）或输出活动指标 JSON |
| `--canary-report [--json] [--top N]` | 只读蜜罐攻击溯源：聚合攻击者画像、分类统计、攻击阶段 / ATT&CK 映射与命中时间线；默认打印摘要与 Top N（默认 10），`--json` 输出完整报告 JSON |
| `--daemon` | 无界面后台守护（`daemon.lock`），配合 `--watchdog` 与系统服务自启 |
| `--watchdog` | 拉起主进程；主进程异常退出写审计日志并 3 秒后重启 |
| `--verify-audit` | 校验 `audit.log` SHA-256 哈希链（通过 0，失败 1） |
| `--collect [目录]` | 只读离线取证包：`snapshot.json` / `alerts.json` / `summary.txt` / `manifest.json` |
| `--hunt <关键字> [--json]` | 本地威胁狩猎：检索进程、连接、服务、事件、告警与自检 IOC |
| `--sync-intel` | 同步威胁情报 IOC 订阅到 `intel.json` |
| `--intel-check [--json]` | 本地中招排查：比对活跃连接、进程命令行、进程文件哈希、告警与蜜罐命中与本地威胁情报；打印摘要或完整报告 JSON |
| `--patch-scan [--json]` | 扫描当前系统可用更新（macOS `softwareupdate --list` / Windows Update COM），输出可用更新数量与标题 |
| `--patch-install [--json]` | 安装当前系统全部可用更新（需管理员 / root 权限），输出安装数量与是否需要重启 |
| `--check-update [--json] [--manifest URL] [--channel stable\|beta]` | 只读检查新版本：配置了签名清单时按通道 / 最低版本 / 灰度 / 定向白名单 / 授权要求评估，未配置则查询 GitHub Releases 公共 API，输出可用版本、本平台安装包、SHA256 与下载地址 |
| `--scan-memory [--pid N] [--json]` | 扫描进程内存与 `forensics/` 转储文件 |
| `--keystream --plain <明文> --cipher <密文> [--scan-dir 目录] [--skip N] [--json]` | 已知明文分析：推导 keystream 并解出复用文件到 `keystream/recovered`，同时报告 ECB 重复块与 IV 复用线索；`--skip` 指定密文头部偏移（默认自动尝试 0/16/12/8/24/32） |
| `--family [--dir 目录] [--package] [--json]` | 家族识别：按后缀与勒索信匹配内置特征库，输出候选家族、证据与解密器建议；`--package` 同时打包勒索信与加密文件头部到 `families/samples-<时间戳>/` |
| `--backup-check [--dir 目录] [--json]` | 备份与快照检查：枚举 Time Machine 本地快照 / VSS 卷影副本，检测云同步目录版本历史入口，输出还原优先级建议 |
| `--dll-hijack [--dir 目录] [--json]` | DLL 劫持 / proxy DLL 检测：解析 DLL 的 PE 导出表，报同名系统 DLL（不在 System32 / SysWOW64）与转发导出占比 ≥80% 的 proxy DLL；未指定 `--dir` 时扫描临时目录 / AppData / 下载 / 启动目录与监控目录，报告写 `dllhijack/report.json` |
| `--security-audit [--json]` | 登录与开机审计：开机时刻与运行时长、在线会话、最近登录 / 开关机记录、失败登录次数（macOS `sysctl` / `who` / `last` / `log show`，Windows PowerShell / `query user` / 安全日志 4625），报告写 `security-audit/report.json` |
| `--rescue-inspect <密文副本> [--json]` | C3RB3R / .L0CK3D 尾部 588 字节布局检查：输出版本标记、处理模式、分段参数、加密区间与尾部 SHA-256，不读取密钥记录；仅布局检查，不代表密钥可用或可恢复 |
| `--rescue-decrypt --copy-root <副本根目录> --input-copy <密文副本> --master-file <48字节主材料> --output <新文件> --marker <8位十六进制> [--expected-sha256 <64位十六进制>] [--json]` | C3RB3R 严格副本解密：绑定期望会话标记，独占创建输出并流式解密，失败自动清理；提供期望 SHA-256 时做完整内容验证，否则标注仅密钥记录校验 |
| `--rescue-scan <内存转储或RAM副本> [--out <候选目录>] [--json]` | 提取 C3RB3R master（AES-256 密钥扩展 + 前置 IV16）与 ChaCha8 状态候选；原始密钥写 0600 / 0400 私有文件，报告与终端只展示打码值与 SHA-256 |
| `--rescue-indicators <已保存文件> [--out <报告文件>] [--max <每标记上限>] [--json]` | 固定攻击指示器扫描：有界命中与上下文写私有报告，不解码不执行，不证明攻击利用路径 |
| `--seal-evidence <源目录> --dest <新目标目录> [--json]` | 证据封存：复制到不存在的新目录，逐文件 SHA-256 读回校验，生成 `SEAL.json` 与 `SEAL.sha256`，符号链接与特殊文件仅记元数据 |
| `--verify-seal <已封存目录> [--json]` | 封存校验：核对清单摘要并逐文件重算 SHA-256，发现篡改、缺失或大小不一致即失败 |
| `--esf-feed <路径>` / `--esf-response <路径>` | 接入外部 ESF JSONL 事件流并写回 AUTH `allow` / `deny` 决策；`--esf-feed` 也读取环境变量 `RANSOM_GUARD_ESF_FEED`，`--esf-response` 缺省为 `-`（stdout），也可指定追加写入文件 |
| `--esf-native [--json] [--seconds N]` / `--esf-status [--json]` | 原生 ESF helper 前台诊断（写策略 → 探活 → 流式输出拦截事件）与只读状态（平台 / helper / entitlement / 策略路径 / 运行状态；Windows 同时输出 minifilter 服务与加载状态） |
| `--remediate [--dry-run] [--json]` | 中毒后应急处置：结束危险进程、隔离可执行文件、停用持久化项并回滚保险箱副本；`--dry-run` 只输出步骤，需先退出正在运行的界面实例 |
| `--mode panel --control <URL> [--token T] [--check]` | 集群远程控制台（只访问 Control HTTP/API），查看 Agent / 告警 / 策略漂移 / Hunt / 命令 / 审计 |
| `--db <DSN>`（master）/ `--outbox <路径>`（agent） | 集群角色参数：Master PostgreSQL DSN 与 Agent SQLite outbox 路径，详见「分布式集群（P8b / P8c）」 |
| `--tls-cert/--tls-key/--tls-ca/--tls-revoked`（master）、`--master-tls-*`/`--listen-tls-*`/`--auth-config`（control）、`--tls-*`（agent）、`--control-ca`（panel） | P8c 集群安全参数：内部 mTLS、Control HTTPS、RBAC/OIDC 配置与 Panel CA 证书 |
| `--retention-*-days` / `--retention-interval-secs`（master） | P8c 保留策略：告警 / 审计 / 终态命令 / Hunt 保留天数（0 表示永久保留）与后台清理周期 |
| `--machine-code` | 输出本机机器码（授权码绑定用） |
| `--license-keygen [私钥文件]` | 生成 Ed25519 授权密钥对并保存私钥，输出构建用公钥 |
| `--gen-license --machine <机器码> ...` | 使用私钥签发 `license` / `uninstall` 授权码 |
| `--verify-auth-code <授权码>` | 校验授权码签名、机器码与有效期（通过 0，失败 1） |

## 规则与扩展

```text
rules/
├── windows/command.yaml    # Windows 命令与载荷特征（41 条）
├── macos/command.yaml      # macOS 防御规避特征（13 条）
├── posture/policy.yaml     # 安全自检策略（Wazuh SCA 风格）
└── signature/macos.yaml    # macOS 代码签名策略（Santa 风格）
```

规则查找顺序：`RANSOM_GUARD_RULES_DIR` → 可执行文件同目录 `rules/` → 上级目录 `rules/` → macOS App `Resources/rules/` → 当前工作目录 `rules/`加载失败或单文件解析错误会在界面「运行状态 → 规则库」与 stderr 显示

自定义命令规则示例：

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

macOS 代码签名策略（Santa 风格，支持 TeamID / CDHash / 证书 / 二进制哈希 / SigningID / Identifier 与路径作用域）：

```yaml
version: 1
default_action: deny
rules:
  - type: team_id
    value: "TEAM123456"
    action: allow
    title: "允许公司签名程序"
    paths: ["/Applications/*"]
    exclude_paths: ["/Applications/Untrusted/*"]
  - type: cdhash
    value: "deadbeef*"
    action: deny
    title: "禁止已知恶意 CDHash"
    severity: critical
    attack: ["T1553.002"]
```

ESF 实时事件流（`exec` / `mmap` / `close` / `mount` / `unmount` / `fork` / `exit` / `rename` / `write` / `unlink` / `auth_*`）格式与 AUTH `allow` / `deny` 响应协议见 [规则文件格式](docs/integration/rules.md#esf-事件流格式---esf-feed)

完整字段、匹配语义与自检 / 签名策略格式见 [规则文件格式](docs/integration/rules.md)

## 威胁情报源

| 情报源 | 内容 | 认证 | 接入方式 |
|---|---|---|---|
| [MalwareBazaar](https://bazaar.abuse.ch/browse/) | 恶意样本 SHA-256 哈希（最近 48 小时） | abuse.ch Auth-Key | `mb-api.abuse.ch` CSV 导出 |
| [ThreatFox](https://threatfox.abuse.ch/browse/) | C2 / 载荷 IOC（IP、域名、URL、哈希） | abuse.ch Auth-Key | `threatfox-api.abuse.ch` CSV ZIP 导出 |
| [URLhaus](https://urlhaus.abuse.ch/browse/) | 恶意分发 URL | abuse.ch Auth-Key | `urlhaus-api.abuse.ch` CSV 导出 |
| [TweetFeed](https://tweetfeed.live) | X/Twitter 实时 IOC（每 15 分钟更新） | 免 Key | `today.csv` |
| [ThreatFeeds.io](https://threatfeeds.io) | 免费开源情报源聚合 | 免 Key | 解析站点内嵌目录并并发拉取可用免费源 |

- abuse.ch 统一 Auth-Key 在 [auth.abuse.ch](https://auth.abuse.ch/) 免费申请，三个 abuse.ch 源共用
- 设置页可逐源开关、设置自动刷新间隔（1–72 小时，默认 6 小时），并查看每个源最近一次同步状态与 IOC 数量
- 情报命中 IP / 域名 / URL / SHA-256 会生成严重告警，并按通知配置推送钉钉 / 企业微信；可选开启「情报同步新增摘要」
- 也支持额外填写自定义 IOC 订阅源（HTTP(S) URL、`file://` 或本地绝对路径，JSON / CSV / 纯文本）

## 配置示例

数据目录：Windows `C:\ProgramData\RansomGuard`，macOS `~/Library/Application Support/RansomGuard`；配置文件为 `config.json`（加载时自动清洗非法项并记入处置记录）：

```json
{
  "shield_enabled": true,
  "auto_kill": true,
  "auto_block_ip": true,
  "auto_forensics": true,
  "blacklist": ["203.0.113.66", "203.0.113.77"],
  "watch_dirs": ["/Users/you/Documents", "/Users/you/Desktop", "/Users/you/Downloads"],
  "watch_exts": [".locked", ".encrypted", ".crypt"],
  "burst_threshold": 20,
  "block_ttl_secs": 3600,
  "notify_enabled": false,
  "dingtalk_webhook": "",
  "wecom_webhook": "",
  "notify_intel_sync": false,
  "self_protect": true,
  "license_code": "",
  "theme": "slate",
  "sqlite_enabled": true,
  "event_retention_days": 30,
  "intel_enabled": true,
  "abusech_auth_key": "",
  "intel_source_malwarebazaar": true,
  "intel_source_threatfox": true,
  "intel_source_urlhaus": true,
  "intel_source_tweetfeed": true,
  "intel_source_threatfeeds": true,
  "intel_refresh_hours": 6,
  "intel_feed_url": "",
  "virustotal_api_key": "",
  "abuseipdb_api_key": "",
  "memscan_enabled": true,
  "file_guard_enabled": true,
  "exec_guard_enabled": true,
  "activity_monitor_enabled": true,
  "activity_cpu_threshold": 90,
  "activity_memory_mb": 2048,
  "activity_disk_write_mbps": 20,
  "activity_net_tx_mbps": 2,
  "activity_gpu_threshold": 85
}
```

- `theme`：界面主题（`slate` / `aurora` / `violet` / `ember` / `light`）
- `sqlite_enabled` / `event_retention_days`：SQLite 事件存储开关与告警保留天数（1–365，默认 30），异常自动回退内存
- `self_protect` / `license_code`：自我防护开关与绑定本机的离线授权码（关闭防护与卸载时校验）
- `intel_enabled` / `intel_feed_url` / `abusech_auth_key`：威胁情报总开关、自定义 IOC 订阅源与 abuse.ch 统一 Auth-Key；`virustotal_api_key` / `abuseipdb_api_key` 为可选的在线信誉查询密钥
- `memscan_enabled` / `file_guard_enabled` / `exec_guard_enabled`：危险进程内存与取证转储扫描、ESF AUTH 文件操作拦截、ESF AUTH_EXEC 执行拦截开关
- `esf_native_enabled`：原生 ESF 内核拦截开关（仅 macOS，默认关闭；保存后即时启停 helper）
- `activity_monitor_enabled` / `activity_cpu_threshold` / `activity_memory_mb` / `activity_disk_write_mbps` / `activity_net_tx_mbps` / `activity_gpu_threshold`：活动监视与异常占用检测开关及阈值（CPU 为单核 100% 口径，多核可超过 100%；默认 90% / 2048 MB / 20 MB/s / 2 MB/s / 85%，保存时自动限幅）

## 分布式集群（P8b / P8c）

Kubernetes 部署清单与快速上手见 [deploy/k8s/README.md](deploy/k8s/README.md)（PostgreSQL + Master + Control + Tunnel Edge + 演示 Agent）

```mermaid
flowchart LR
  A1[Agent 终端 1<br/>SQLite outbox] -- mTLS gRPC 双向流 --> M[Master<br/>PostgreSQL / 内存回退<br/>mTLS + 保留清理]
  A2[Agent 终端 N<br/>SQLite outbox] -- mTLS gRPC 双向流 --> M
  C1[Control 副本 1<br/>HTTPS / SSE / RBAC] -- 内部 mTLS gRPC --> M
  C2[Control 副本 N<br/>HTTPS / SSE / RBAC] -- 内部 mTLS gRPC --> M
  P[远程面板 / 浏览器] -- HTTPS + Bearer --> C1
```

```bash
# 一键演练（P8c）：自动生成演示 PKI，启用 Master/Control/Agent mTLS、Control HTTPS 与 RBAC
./target/release/ransom-guard-demo-cluster

# 手工启动（Master 设置 --db 或 DATABASE_URL 启用 PostgreSQL 持久化，不设置时回退内存态）
export DATABASE_URL='postgres://postgres:rgpass@127.0.0.1:5432/rgdb?sslmode=disable'
./target/release/ransom-guard-master --listen 127.0.0.1:19090 --db "$DATABASE_URL"
./target/release/ransom-guard-control --listen 127.0.0.1:8284 --master 127.0.0.1:19090
./target/release/ransom-guard --mode agent --master 127.0.0.1:19090 --agent-id demo-01 --demo-alert \
  --outbox /var/lib/ransom-guard/agent_outbox.db --work-dir /var/lib/ransom-guard --demo-data
./target/release/ransom-guard --mode panel --control http://127.0.0.1:8284 --check
```

P8c 安全与留存示例：

```bash
# 1) 初始化 PKI（ECDSA P-256 CA / 服务端证书 / 默认 Control 证书），签发 Agent 与 Control 证书
./target/release/ransom-guard-master pki init --dir ./pki --server-name localhost
./target/release/ransom-guard-master pki issue-agent --dir ./pki --agent-id demo-01 --out ./pki/agents
./target/release/ransom-guard-master pki issue-control --dir ./pki --name ops --out ./pki/control-clients
./target/release/ransom-guard-master pki revoke --dir ./pki --cert ./pki/agents/demo-01.crt

# 2) Master：内部 mTLS + 吊销列表 + 保留策略（默认告警 30d / 审计 90d / 终态命令 90d / Hunt 30d / 周期 3600s）
./target/release/ransom-guard-master --listen 127.0.0.1:19090 --db "$DATABASE_URL" \
  --tls-cert pki/server.crt --tls-key pki/server.key --tls-ca pki/ca.crt --tls-revoked pki/revoked.txt \
  --retention-alerts-days 30 --retention-audit-days 90 --retention-commands-days 90 \
  --retention-hunts-days 30 --retention-interval-secs 3600

# 3) Control：mTLS 连接 Master，HTTPS 面向 Panel/浏览器，RBAC + OIDC 鉴权
./target/release/ransom-guard-control --listen 127.0.0.1:8284 --master 127.0.0.1:19090 \
  --master-tls-ca pki/ca.crt --master-tls-cert pki/control-clients/ops.crt --master-tls-key pki/control-clients/ops.key \
  --listen-tls-cert pki/server.crt --listen-tls-key pki/server.key --auth-config pki/auth.yaml

# 4) Agent：mTLS 证书 CN 必须与 --agent-id 一致
./target/release/ransom-guard --mode agent --master 127.0.0.1:19090 --agent-id demo-01 --demo-alert --demo-data \
  --tls-ca pki/ca.crt --tls-cert pki/agents/demo-01.crt --tls-key pki/agents/demo-01.key

# 5) Panel：访问自签 HTTPS Control 时指定 CA
./target/release/ransom-guard --mode panel --control https://127.0.0.1:8284 --control-ca pki/ca.crt --check
```

`pki/auth.yaml` 示例（静态令牌 + OIDC，可只配置其中之一；角色：`viewer` 只读、`operator` 操作、`approver` 审批、`admin` 含保留清理）：

```yaml
tokens:
  - name: alice
    token: "alice-operator-token"
    roles: [operator]
  - name: bob
    token: "bob-approver-token"
    roles: [approver]
  - name: carol
    token: "carol-admin-token"
    roles: [admin]
  - name: dave
    token: "dave-viewer-token"
    roles: [viewer]
oidc:
  issuer: "https://idp.example.com"
  audience: "ransom-guard"
  jwks_url: "https://idp.example.com/.well-known/jwks.json"   # 省略时从 issuer/.well-known/openid-configuration 获取
  principal_claim: "sub"
  roles_claim: "roles"
  role_mapping:
    operator: ["rg-operators"]
    approver: ["rg-approvers"]
    admin: ["rg-admins"]
    viewer: ["rg-viewers"]
  default_roles: ["viewer"]
  ca_file: "/etc/ssl/private-idp-ca.pem"   # 可选：自签 IdP 的 CA
```

P8b 能力与约束：

- **Master 持久化**：`--db` / `DATABASE_URL` 指定 PostgreSQL（最小内置 wire 客户端，支持 trust / cleartext / md5 / SCRAM-SHA-256，暂不支持 TLS，请使用 `sslmode=disable` 并通过内网或隧道保护）；启动自动建表并加载 `agents / alerts / policy_versions / hunts / hunt_results / commands / audit_log / agent_audits`；每次变更写穿落库，存储失败返回 `UNAVAILABLE` 且不伪造成功回执
- **Agent outbox**：本地 SQLite 缓存告警、本地审计（含哈希链）与命令结果，按 `batch_seq` / UUID 幂等补传，收到 `OutboxAck` 后清理；按严重度与容量上限裁剪低价值旧告警；断线指数退避重连（250ms 起，上限 5s）；命令按 `command_id` 去重、校验 TTL 与 nonce，执行前强制本地护栏
- **策略下发与回滚**：发布带版本号与 SHA-256 的 YAML 策略，Agent 校验哈希与 schema 后原子落盘，成功 / 失败回执汇总为漂移；`POST /api/v1/policies/rollback` 回滚到指定或上一版本并重新下发
- **Hunt**：按 `targetAll` / `labels` / `agentIds` 选择器下发本地关键字检索，Agent 限时 10 秒、命中上限 200 条并按 50 条分块回传，Master 聚合进度与结果
- **远程命令**：`kill_process` / `block_ip` / `collect_forensics`，默认待审批（双人复核，申请人不能自批），`autoApprove` 按策略自动放行；TTL 过期自动失效且不补发；结果写入审计哈希链
- **Control API（多副本共享 Master 状态）**：

| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/policies/drift` | 策略漂移汇总与逐 Agent 明细 |
| `POST /api/v1/policies/rollback` | 回滚策略，体 `{"actor":"alice","targetVersion":1}`（省略回滚上一版） |
| `GET /api/v1/hunts` / `POST /api/v1/hunts` | 列出 / 创建 Hunt，体 `{"query":"evil","actor":"hunter","selector":{"targetAll":true}}` |
| `GET /api/v1/hunts/{hunt_id}` | Hunt 进度与全部分块结果 |
| `GET /api/v1/commands` / `POST /api/v1/commands` | 列出 / 创建处置命令，体 `{"agentId":"demo-01","kind":"collect_forensics","params":{},"actor":"alice","ttlSecs":300,"autoApprove":false}` |
| `GET /api/v1/commands/{command_id}` | 单个命令审批、下发与执行结果 |
| `POST /api/v1/commands/{command_id}/approve` | 审批，体 `{"actor":"bob","approve":true,"reason":"同意"}` |
| `GET /api/v1/audit` | 审计哈希链最新记录，支持 `limit` / `actor` / `action` |
| `GET /api/v1/retention` | P8c：读取保留策略配置、最近一次清理报告与审计链锚点 |
| `POST /api/v1/retention/run` | P8c：按当前策略立即执行保留清理（需 `admin` 角色） |
| `GET /api/v1/stream` | SSE 增量事件，事件名含 `agent / alert / policy / hunt / command / audit / overview` |

P8c 能力与约束：

- **TLS/mTLS**：Master 内部 gRPC 使用 rustls（ring）双向 TLS，`--tls-ca` 开启后强制校验客户端证书；Agent 证书 CN 必须等于注册的 `agent_id`，Control 证书 CN 必须为 `control:<name>`，Agent 与 Control 证书不能跨服务使用；`--tls-revoked` 为每行一个十六进制序列号的吊销列表，实时生效；服务端证书/密钥/CA 文件更新自动热加载，支持证书轮换（签发新证书 + 吊销旧证书）；Control `--listen-tls-cert/--listen-tls-key [--listen-tls-ca]` 提供 HTTPS 面板入口
- **RBAC/OIDC**：Control `--auth-config`（YAML/JSON）启用 RBAC，权限按「查看 / 操作 / 审批 / 管理」分离：`viewer` 只读、`operator` 发布策略/确认告警/创建 Hunt 与命令申请、`approver` 审批（不可操作）、`admin` 全部并含保留清理；RBAC 模式下认证主体覆盖请求体 `actor` 并写入 Master 审计与审批记录；静态令牌支持多主体，OIDC 支持 RS256 / ES256 / EdDSA、JWKS 缓存与刷新、Discovery、`iss/aud/exp/nbf` 校验、`role_mapping` 与默认角色；仅传 `--token` 时保持 P8a/P8b 单一 Token 兼容模式
- **保留策略**：Master `--retention-alerts-days` / `--retention-audit-days` / `--retention-commands-days` / `--retention-hunts-days`（默认 30 / 90 / 90 / 30，0 表示永久保留）与 `--retention-interval-secs`（默认 3600，0 表示仅手动）；后台任务与 `POST /api/v1/retention/run` 清理过期告警、终态命令、已结束 Hunt 及结果与审计前缀；审计清理会记录 `audit_anchor`（已清理最后序号与哈希）并无缝承接后续审计链，PostgreSQL 重启后锚点恢复续链
- **尚未覆盖**：Master PostgreSQL 最小 wire 客户端仍不支持数据库连接 TLS（请使用 `sslmode=disable` 并通过内网/隧道保护）；原生时间分区与冷归档、指标/日志/Trace、OTLP/Syslog/SIEM 导出与 Playbook 对接属于后续阶段，见 [分布式架构设计](docs/architecture/distributed.md)

## 安全边界与免责声明

RansomGuard 是**用户态行为检测与快速止血工具**：

- **内核态强制拦截依赖签名能力**：macOS 需 Apple 特批的 EndpointSecurity entitlement 并以 root 运行 helper；Windows 提供 minifilter 驱动骨架，但需自行用 WDK 构建并完成 Microsoft 驱动签名后才能加载，未加载时通过 `--esf-feed` / `--esf-response` 接入外部已签名驱动或 EDR
- **内存扫描受权限限制**：Windows 需管理员读取其他进程；macOS 非 root / 未授权进程 `task_for_pid` 会失败，可依赖 `forensics/` 转储扫描兜底
- **密钥试解有明确边界**：只对「内存里真实取到、且能通过明文结构校验」的密钥输出结果——认证加密（AES-GCM 等）不校验 tag，自定义无结构流密码与白盒算法无法静态识别，密钥用完即清零或被 RSA/ECIES 封装时无法恢复；多轮加密默认展开 3 层、深度试解到 7 层，候选/组合超过预算时会标注「未穷尽」，不会伪造「已解密」；关机后能否恢复取决于磁盘上的内存载体（`hiberfil.sys` / `pagefile.sys` / `MEMORY.DMP` / `/var/vm`）是否保留，评估与实现路线见 [关机后恢复方案](docs/architecture/offline-recovery.md)
- **活动监视指标受平台/权限限制**：macOS 通过 `proc_pid_rusage` / `proc_pidinfo` 采集本用户进程的 CPU、内存、线程、磁盘读写与能耗，通过 `nettop` 采集网络收发，无公开的非特权按进程 GPU 接口（显示 `—`），其他用户进程可能因权限不足缺少指标；Windows 通过性能计数器获取 CPU / 磁盘读写 / GPU（best effort），网络收发与能耗无低开销按进程接口（显示 `—`）；首次采样无历史基线时速率显示 `—`，异常占用需连续 2 个采集周期命中才告警
- **在线情报需自行配置**：启用在线查询会将可疑外联 IP / 危险进程哈希发送到 VirusTotal / AbuseIPDB，敏感环境请使用本地 IOC 源或关闭 `intel_enabled`
- **不替代商业杀毒 / EDR**：建议与系统自带防护、备份与补丁管理配合使用
- **授权使用**：仅限自有资产或已获明确授权的安全评估、应急响应与防御研究，不得用于未授权访问或攻击

更多实现边界与平台差异见 [概览](docs/overview.md)

## 项目结构

```text
src/
├── main.rs / app/          # 入口装配、模式分发、单实例锁、看门狗
├── ui.rs + ui/remote.rs    # egui 控制台、实时大屏、全屏锁定、集群控制台
├── core/
│   ├── collect/            # 平台采集调度、演示数据、离线取证包
│   ├── detect/             # 外置规则加载、场景引擎、签名策略、安全自检
│   ├── watch/              # 文件监控、蜜罐、场景漏桶、launchd 监控
│   ├── respond/            # 自动处置、Decision TTL、ESF 文件拦截
│   ├── correlate.rs        # 事件关联流水线
│   ├── forensics.rs        # 自动内存取证
│   ├── keyscan.rs          # 内存密钥提取与算法反推
│   ├── cryptorecover.rs    # 密钥试解、多轮解密与明文结构验证
│   ├── notify.rs           # 钉钉 / 企微通知
│   ├── esf.rs / intel.rs / virusdb.rs / memscan.rs / hunt.rs / audit/
│   └── util/
├── platform/               # Windows / macOS 采集、处置、签名与基线
├── model/                  # 领域模型与 Shared 共享状态（含 virus_db 病毒库模型）
├── constants/ / config/    # 常量、配置加载清洗与持久化
├── security/               # P8c：PKI 证书签发/解析、异步 TLS/mTLS 传输层
├── master/ / controlapi/ / agent/ / protocol/  # 集群骨架
└── bin/                    # 主程序外的集群与安装向导可执行入口
assets/virusdb/seed.json    # 内置病毒库种子（哈希 + 规则 + 后缀）
esf/                        # macOS RansomGuardESF（Swift + EndpointSecurity + entitlement）
drivers/windows/            # Windows minifilter 驱动骨架（WDK 工程 + 构建脚本）
rules/                      # 外置检测、自检与签名策略
scripts/                    # 安装 / 卸载脚本（含 minifilter 安装与策略下发）
docs/                       # 概览、架构、规则格式与参考资料
```

## 文档

- [概览](docs/overview.md) —— 当前实现口径、模块职责、检测与处置规则、配置与限制
- [macOS EDR 架构方案](docs/architecture/macos-edr.md) —— 目标架构与演进路径
- [关机后（无内存）恢复方案](docs/architecture/offline-recovery.md) —— 磁盘内存载体、业界流程、案例对照与实现优先级
- [分布式架构设计](docs/architecture/distributed.md) —— Agent / Master / Control 契约与 P8 拆分
- [规则文件格式](docs/integration/rules.md) —— 外置规则、自检与签名策略
- [工程改造计划](docs/architecture/implementation-plan.md) —— 工程拆分原则与阶段计划
- [参考资料](docs/references.md) —— Apple 文档、开源项目与威胁情报来源

## 路线图

- [x] P8b：Master PostgreSQL 持久化、Agent outbox / 重传、策略下发回滚、Hunt / 远程命令与审计
- [x] P8c（安全与留存）：TLS/mTLS 证书轮换与吊销、RBAC/OIDC、事件保留策略与审计锚点
- [ ] P8c（可观测性）：指标 / 日志 / Trace、OTLP/SIEM 导出与原生分区归档
- [ ] 规则热加载与规则测试框架
- [x] 可选 SQLite 事件存储（`events.db` WAL、告警持久化与重启恢复、保留策略清理、异常回退内存）
- [ ] 跨平台统一安装包签名

## 贡献

欢迎提交 Issue 与 PR：

1. Fork 并创建特性分支
2. `cargo test` 与 `cargo run -- --demo --check` 必须通过
3. 涉及规则或行为变更时同步更新 `docs/overview.md` 与对应文档
4. 提交 PR 时说明变更动机、影响面与验证方式

## 商用授权与支持

- 本仓库以 MIT 协议开源，可自由用于商业环境
- 需要**商用授权、定制开发、私有化部署、安全评估或二次开发支持**，请在本仓库 [Issues](https://github.com/kamalyes/ransom-guard/issues) 留言并注明「商用咨询」，会按留言顺序跟进
- 请勿在 Issues 中提交任何授权码、私钥、客户数据或生产环境凭证

## 许可证

本项目基于 [MIT License](LICENSE) 开源

作者：**kamalyes** · 邮箱：mryu168@163.com

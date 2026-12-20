# Ransom Guard 文档索引

Ransom Guard 的文档按用途分三类：概览、架构与规则、参考文档；改代码时同步改对应文档，图只用 Mermaid，不另存图片

## 概览

| 文档 | 内容 |
|---|---|
| [概览](overview.md) | 运行模式与边界、进程与模块、Windows / macOS 采集与检测规则、文件监控与诱饵、事件关联 / 自动取证 / 外发通知、处置与安全护栏、界面与大屏、配置与审计数据、现状限制、分布式集群骨架 |

## 架构与规则

| 文档 | 内容 |
|---|---|
| [macOS EDR 架构方案](architecture/macos-edr.md) | 目标架构：权限分层（Lite / Full / ESF / Managed）、五层数据流、事件与进程模型、Sigma 风格规则、处置与自保护、模块改造、签名部署与权限清单、演进阶段 |
| [工程改造计划](architecture/implementation-plan.md) | 工程结构与拆分原则、现有文件去向、参考项目能力落位、分层依赖约定、P1–P8 分阶段计划与验收、质量门禁、文档同步、风险回滚与开工顺序 |
| [分布式 Agent / Master / Control 架构设计](architecture/distributed.md) | 多端点 EDR 目标架构：Agent（原 Slave）端侧自治与 outbox、Master 状态与调度、Control 无状态 HTTP/SSE 边缘、Panel 只访问 Control；协议契约、策略/Hunt/命令闭环、安全护栏、降级与 P8 拆分、关键选型 |
| [规则文件格式](integration/rules.md) | 外置规则 YAML 文件位置、加载顺序、字段语义、匹配与处置、加载诊断与校验回归 |
| [关机后（无内存）恢复方案](architecture/offline-recovery.md) | 关机 / 蓝屏 / 进程退出后的可恢复性判定：`hiberfil.sys` / `pagefile.sys` / `MEMORY.DMP` / WER 转储 / `/var/vm` 载体清单、DFIR 手工流程、NotPetya / Hive / Phobos / BlackCat / LockBit / STOP 案例对照、已知明文与 keystream 复用、备份快照优先、批量并行解密设计与不可行清单 |

## 参考文档

| 文档 | 内容 |
|---|---|
| [参考文档](references.md) | Apple 官方文档与规范、参考开源项目、规则与威胁情报、行业文章与评测、关键摘录、工具链依赖，按来源标注用途 |

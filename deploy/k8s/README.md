# RansomGuard Kubernetes 部署

本目录提供最小可运行的 Kubernetes 部署：PostgreSQL、Master、Control（React 控制台）、Tunnel Edge、演示 Agent 与演示 Web 服务

## 架构

```text
浏览器 / Panel ── HTTPS + Bearer ──> Service control:8284
                                           │ mTLS gRPC
                                           ▼
终端 Agent ── mTLS gRPC ──> Service master:19090 ──> PostgreSQL
    │
    └── mTLS 隧道注册 ──> Service tunnel-edge:19443
公网 HTTP 请求 ──> Service tunnel-edge:18080 ──> Agent 本机/集群内服务 demo-web:80
```

## 快速开始（k3d 示例）

前置条件：Docker、kubectl、k3d、Rust 工具链

```bash
# 1) 创建本地集群
k3d cluster create rg --agents 1

# 2) 构建镜像并导入集群
docker build -t ransom-guard:local .
k3d image import ransom-guard:local -c rg

# 3) 生成 PKI、创建 Secret 并应用清单
bash deploy/k8s/deploy.sh
```

`deploy.sh` 会在 `deploy/k8s/pki/` 生成本地 PKI，其中 `server.crt` 的 SAN 覆盖：

- `master.ransom-guard.svc.cluster.local`
- `control.ransom-guard.svc.cluster.local`
- `tunnel-edge.ransom-guard.svc.cluster.local`
- `localhost`

如需自定义 SAN，可在首次部署前设置：

```bash
SERVER_NAMES="master.ransom-guard.svc.cluster.local,control.ransom-guard.svc.cluster.local,tunnel-edge.ransom-guard.svc.cluster.local,console.example.com,localhost" \
  bash deploy/k8s/deploy.sh
```

## 访问控制台

```bash
kubectl -n ransom-guard port-forward svc/control 8284:8284
```

浏览器打开 `https://localhost:8284`（自签证书需手动信任），使用演示令牌登录：

| 令牌 | 角色 |
| --- | --- |
| `demo-viewer-token` | viewer 只读 |
| `demo-operator-token` | operator 操作 |
| `demo-approver-token` | approver 审批 |
| `demo-admin-token` | admin 管理 |

## 验证 Tunnel Edge

Agent 启动时已注册子域名 `demo`，转发目标为集群内 `demo-web:80`：

```bash
kubectl -n ransom-guard port-forward svc/tunnel-edge 18080:18080
```

另开终端：

```bash
# 本地端口转发方式：用调试头指定子域名
curl -H "X-Tunnel-Subdomain: demo" http://127.0.0.1:18080/

# 也可以用 Host 方式
curl -H "Host: demo.localhost" http://127.0.0.1:18080/

# 查看已注册隧道（需要 Tunnel Token）
curl -H "Authorization: Bearer change-me-tunnel-token" \
  http://127.0.0.1:18080/_tunnel/tunnels
```

返回 nginx 默认页即表示 `公网请求 -> Tunnel Edge -> Agent -> demo-web` 链路已打通

## 常用排查命令

```bash
kubectl -n ransom-guard get pods,svc
kubectl -n ransom-guard logs deploy/master --tail=100
kubectl -n ransom-guard logs deploy/control --tail=100
kubectl -n ransom-guard logs deploy/tunnel-edge --tail=100
kubectl -n ransom-guard logs deploy/agent-demo --tail=100
```

## 清理

```bash
kubectl delete -k deploy/k8s
k3d cluster delete rg
```

## 生产注意事项

- 替换 `deploy/k8s/secrets.yaml` 中的演示数据库密码、Auth Token 与 Tunnel Token，建议改用 External Secrets 或 Sealed Secrets
- 生产环境建议使用外部 PostgreSQL，移除 `postgres.yaml` 并修改 `ransom-guard-db` 的 `DATABASE_URL`
- 将 `control` 与 `tunnel-edge` 的证书替换为受信任证书，并通过 Ingress 或 LoadBalancer 暴露 8284 与 18080
- `master:19090` 与 `tunnel-edge:19443` 只应在集群内或内网可达，不要直接暴露公网
- `tunnel-edge` 当前为单副本内存注册表，多副本部署前需要引入共享注册中心或会话粘性
- 公网使用自定义隧道域名时，将 `configmap.yaml` 的 `TUNNEL_DOMAIN` 改为真实域名，并把 `*.tunnel.example.com` 解析到入口
- 演示 Agent 使用 `emptyDir` 保存 outbox，Pod 重建会丢失本地队列；生产端侧 Agent 应部署在终端主机或使用持久化卷
- `deploy/k8s/pki/` 含私钥，已被 `.gitignore` 忽略，请勿提交到版本库

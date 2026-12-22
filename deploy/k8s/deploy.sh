#!/usr/bin/env bash
# 一键部署 RansomGuard 到 Kubernetes（PKI + Secret + Kustomize）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NAMESPACE="${NAMESPACE:-ransom-guard}"
KUBECTL="${KUBECTL:-kubectl}"
PKI_DIR="${PKI_DIR:-$ROOT/deploy/k8s/pki}"
MASTER_BIN="${MASTER_BIN:-$ROOT/target/release/ransom-guard-master}"
SERVER_NAMES="${SERVER_NAMES:-master.ransom-guard.svc.cluster.local,control.ransom-guard.svc.cluster.local,tunnel-edge.ransom-guard.svc.cluster.local,localhost}"
IMAGE="${IMAGE:-ransom-guard:local}"

if [[ "${BUILD_IMAGE:-0}" == "1" ]]; then
  echo "==> 构建镜像 $IMAGE"
  docker build -t "$IMAGE" "$ROOT"
fi
if [[ -n "${K3D_CLUSTER:-}" ]]; then
  echo "==> 导入镜像到 k3d 集群 $K3D_CLUSTER"
  k3d image import "$IMAGE" -c "$K3D_CLUSTER"
fi

if [[ ! -x "$MASTER_BIN" ]]; then
  echo "==> 构建 ransom-guard-master（用于生成 PKI）"
  (cd "$ROOT" && cargo build --release --bin ransom-guard-master)
fi

if [[ ! -f "$PKI_DIR/ca.crt" ]]; then
  echo "==> 生成 PKI 到 $PKI_DIR"
  "$MASTER_BIN" pki init --dir "$PKI_DIR" --server-name "$SERVER_NAMES"
else
  echo "==> 复用已有 PKI $PKI_DIR"
fi
"$MASTER_BIN" pki issue-control --dir "$PKI_DIR" --name ops --out "$PKI_DIR/control-clients"
"$MASTER_BIN" pki issue-agent --dir "$PKI_DIR" --agent-id demo-agent --out "$PKI_DIR/agents"

echo "==> 创建命名空间与 PKI Secret"
"$KUBECTL" apply -f "$ROOT/deploy/k8s/namespace.yaml"
"$KUBECTL" -n "$NAMESPACE" create secret generic ransom-guard-pki \
  --from-file=ca.crt="$PKI_DIR/ca.crt" \
  --from-file=server.crt="$PKI_DIR/server.crt" \
  --from-file=server.key="$PKI_DIR/server.key" \
  --from-file=control.crt="$PKI_DIR/control-clients/ops.crt" \
  --from-file=control.key="$PKI_DIR/control-clients/ops.key" \
  --from-file=revoked.txt="$PKI_DIR/revoked.txt" \
  --from-file=demo-agent.crt="$PKI_DIR/agents/demo-agent.crt" \
  --from-file=demo-agent.key="$PKI_DIR/agents/demo-agent.key" \
  --dry-run=client -o yaml | "$KUBECTL" apply -f -

echo "==> 应用 Kustomize 清单"
"$KUBECTL" apply -k "$ROOT/deploy/k8s"

echo "==> 等待工作负载就绪"
"$KUBECTL" -n "$NAMESPACE" rollout status statefulset/postgres --timeout=180s
"$KUBECTL" -n "$NAMESPACE" rollout status deployment/master --timeout=180s
"$KUBECTL" -n "$NAMESPACE" rollout status deployment/control --timeout=180s
"$KUBECTL" -n "$NAMESPACE" rollout status deployment/tunnel-edge --timeout=180s
"$KUBECTL" -n "$NAMESPACE" rollout status deployment/demo-web --timeout=180s
"$KUBECTL" -n "$NAMESPACE" rollout status deployment/agent-demo --timeout=180s

cat <<EOF

部署完成
  查看 Pod:
    $KUBECTL -n $NAMESPACE get pods

  打开 Web 控制台（另开终端）:
    $KUBECTL -n $NAMESPACE port-forward svc/control 8284:8284
    浏览器访问 https://localhost:8284 ，令牌 demo-admin-token（自签证书需手动信任）

  验证 Tunnel Edge（另开终端）:
    $KUBECTL -n $NAMESPACE port-forward svc/tunnel-edge 18080:18080
    curl -H "X-Tunnel-Subdomain: demo" http://127.0.0.1:18080/
    curl -H "Authorization: Bearer change-me-tunnel-token" http://127.0.0.1:18080/_tunnel/tunnels
EOF

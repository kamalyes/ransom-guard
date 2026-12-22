# syntax=docker/dockerfile:1

# 1) 构建 React 控制台，供 Control 二进制内嵌
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json ./
RUN npm install --no-audit --no-fund
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src ./src
RUN npm run build

# 2) 构建主程序与集群服务端二进制
FROM rust:1-bookworm AS builder
WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock build.rs ./
COPY proto ./proto
COPY src ./src
COPY vendor ./vendor
COPY rules ./rules
COPY --from=web /src/web/dist ./web/dist
RUN cargo build --release \
    --bin ransom-guard \
    --bin ransom-guard-master \
    --bin ransom-guard-control

# 3) 运行时镜像：无界面角色（master/control/agent/tunnel-edge）
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgl1 libx11-6 libxkbcommon0 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/ransom-guard --shell /usr/sbin/nologin ransomguard \
    && mkdir -p /var/lib/ransom-guard /etc/ransom-guard \
    && chown -R 10001:10001 /var/lib/ransom-guard
COPY --from=builder /src/target/release/ransom-guard /usr/local/bin/ransom-guard
COPY --from=builder /src/target/release/ransom-guard-master /usr/local/bin/ransom-guard-master
COPY --from=builder /src/target/release/ransom-guard-control /usr/local/bin/ransom-guard-control
USER 10001:10001
WORKDIR /var/lib/ransom-guard
EXPOSE 19090 8284 19443 18080
CMD ["/usr/local/bin/ransom-guard"]

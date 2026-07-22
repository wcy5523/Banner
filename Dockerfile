# ===== 编译阶段 =====
FROM golang:1.26-alpine AS builder

RUN apk add --no-cache git ca-certificates tzdata
WORKDIR /app

# 利用 Docker layer cache：先下载依赖
COPY go.mod go.sum ./
RUN go mod download && go mod verify

# 复制源码并编译
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X main.version=1.0.0" \
    -o /out/server ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X main.version=1.0.0" \
    -o /out/client ./cmd/client

# ===== 运行阶段 =====
FROM alpine:3.21

# 仅安装运行时必需组件
RUN apk add --no-cache ca-certificates tzdata curl \
    && rm -rf /var/cache/apk/*

# 创建非 root 用户
RUN addgroup -g 10001 banneruser \
    && adduser -D -u 10001 -G banneruser -s /sbin/nologin banneruser

ENV TZ=Asia/Shanghai

# 复制编译产物
COPY --from=builder /out/server /app/server

# 安全加固
USER banneruser:banneruser
EXPOSE 8080

# 健康检查：调用 /health 端点
HEALTHCHECK --interval=15s --timeout=3s --retries=3 --start-period=5s \
    CMD ["curl", "-sf", "http://localhost:8080/health"] || exit 1

ENTRYPOINT ["/app/server"]

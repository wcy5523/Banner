# Banner 指纹识别系统

## 产品概述

接收网络扫描原始数据（IP、Port、Banner），通过指纹规则引擎自动识别目标主机上运行的**协议**、**产品**、**版本**及**操作系统线索**。

系统采用 Client-Server 架构，Server 提供 REST API，Client 为独立 CLI 工具，支持 Docker Compose 一键部署。

### 识别能力

能识别识别失败不会报错，统一返回 `"protocol": "unknown"`：

| 协议     | 覆盖产品                                       |
| -------- | ---------------------------------------------- |
| **SSH**  | OpenSSH, Dropbear                               |
| **HTTP** | nginx, Apache httpd, Jetty, Tomcat, IIS, Caddy |
| **MySQL**| MySQL, MariaDB                                  |
| **Redis**| Redis                                           |
| **FTP**  | vsftpd, ProFTPD, FileZilla                      |
| 其他     | PostgreSQL, MongoDB, SMTP (Postfix/Exim), VNC, Memcached, Elasticsearch, Samba |

---

## 系统架构

```
┌───────────────────────────────────────────────┐
│              Docker Compose                     │
│  ┌──────────┐     ┌─────────────────────────┐ │
│  │ MySQL 8.0│◄───►│  Go Server               │ │
│  │ (内部网络)│     │  POST /fingerprint       │ │
│  └──────────┘     │  GET /health             │ │
│                   └────────┬────────────────┘ │
└────────────────────────────┼──────────────────┘
                             │ HTTP JSON
                    ┌────────▼────────┐
                    │  Client (CLI)    │
                    │  读取JSON文件     │
                    │  发送→展示结果    │
                    └─────────────────┘
```

### 接口

| Method | Path           | Description              |
| ------ | -------------- | ------------------------ |
| POST   | `/fingerprint` | 批量指纹识别              |
| GET    | `/health`      | 健康检查（含规则数、DB状态） |

### 请求/响应格式

**POST /fingerprint**
```json
// Request
{
  "task_name": "scan-2024",
  "items": [
    {"ip": "192.168.1.1", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1"},
    {"ip": "192.168.1.2", "port": 80, "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"}
  ]
}

// Response
{
  "task_id": 0,
  "task_name": "scan-2024",
  "total": 2,
  "results": [
    {"ip": "192.168.1.1", "port": 22, "protocol": "SSH", "product": "OpenSSH", "version": "8.9p1", "os_hint": "", "confidence": 1.0},
    {"ip": "192.168.1.2", "port": 80, "protocol": "HTTP", "product": "nginx", "version": "1.24.0", "os_hint": "", "confidence": 1.0}
  ]
}
```

**GET /health**
```json
{"status": "ok", "rules_loaded": 24, "db": "connected"}
```

### 结果字段说明

| 字段         | 类型    | 说明                                  |
| ------------ | ------- | ------------------------------------- |
| `ip`         | string  | 目标 IP                               |
| `port`       | int     | 端口号                                |
| `protocol`   | string  | 协议名，未识别为 `"unknown"`           |
| `product`    | string  | 产品名（如 OpenSSH, nginx）            |
| `version`    | string  | 版本号                                |
| `os_hint`    | string  | 操作系统线索（如 Ubuntu, Windows）     |
| `confidence` | float64 | 置信度 0.0~1.0，0 表示未识别          |

---

## 技术栈

| 层级       | 技术                   |
| ---------- | ---------------------- |
| 语言       | Go 1.26                |
| HTTP 框架  | Gin (Release 模式)     |
| 数据库     | MySQL 8.0（可选）      |
| 规则格式   | YAML（与代码解耦）     |
| 规则嵌入   | Go embed               |
| 部署       | Docker Compose         |

---

## 项目结构

```
goproject/
├── cmd/
│   ├── server/main.go       # 服务端入口
│   └── client/main.go       # 客户端 CLI 入口
├── internal/
│   ├── api/router.go        # 路由 + POST /fingerprint + GET /health
│   ├── config/config.go     # 配置加载 + 规则文件解析
│   ├── db/mysql.go          # MySQL 连接池（可选持久化）
│   ├── fingerprint/
│   │   ├── engine.go        # 三阶段指纹匹配引擎
│   │   └── engine_test.go   # 单元测试（10 个用例）
│   └── model/model.go       # 数据模型（Rule, ScanItem, Result）
├── rules/
│   ├── fingerprints.yaml    # 指纹规则库（与代码完全解耦）
│   └── embed.go             # Go embed 内嵌规则文件
├── sample/
│   └── scan_data.json       # 示例扫描数据
├── Dockerfile               # 服务端镜像（生产级多阶段构建）
├── Dockerfile.client        # 客户端镜像
└── docker-compose.yml       # 一键启动
```

---

## 指纹匹配引擎

### 三阶段匹配

```
输入 Banner
    │
    ▼
┌──────────────────┐
│ 1. 关键词预筛选    │  遍历所有规则，检查 Banner 是否包含全部关键词
│    (不区分大小写)  │  全部命中 → 候选规则集（按优先级降序排列）
└──────┬───────────┘
       │ 候选规则集
       ▼
┌──────────────────┐
│ 2. 正则精确匹配    │  按优先级逐个使用 banner_regex 匹配
│                   │  命中 → 同时用 version_regex 提取版本
│                   │  用 os_regex 提取操作系统线索
└──────┬───────────┘
       │ 未命中
       ▼
┌──────────────────┐
│ 3. 降级匹配       │  使用第一个关键词匹配的规则
│                   │  尝试从候选规则中提取版本和 OS
│                   │  置信度较低 (0.5)
└──────────────────┘
```

### 置信度

| 匹配结果                      | 置信度 |
| ----------------------------- | ------ |
| 空 Banner / 无关键词命中      | 0      |
| 关键词命中 + 无正则 + 无版本  | 0.5    |
| 关键词命中 + 正则匹配 + 无版本 | 0.9    |
| 关键词命中 + 正则匹配 + 有版本 | 1.0    |

### 规则示例 (YAML)

```yaml
- name: OpenSSH
  protocol: SSH
  product: OpenSSH
  keywords: ["SSH", "OpenSSH"]
  banner_regex: 'SSH-.*OpenSSH'
  version_regex: 'OpenSSH[_-]([\d.p]+)'
  os_regex: '\b(Ubuntu|Debian|CentOS|RHEL|FreeBSD)\b'
  priority: 100
  description: OpenSSH 远程服务
```

---

## 快速开始

### 一键启动

```bash
docker-compose up -d
# Server: http://localhost:8080
# health: curl http://localhost:8080/health
```

### 使用客户端

```bash
# 编译客户端
go build -o banner-client ./cmd/client

# 单次识别
./banner-client sample/scan_data.json

# 指定服务端地址
BANNER_SERVER=http://192.168.1.100:8080 ./banner-client data.json
```

### API 调用

```bash
curl -X POST http://localhost:8080/fingerprint \
  -H "Content-Type: application/json" \
  -d '{
    "task_name": "api-test",
    "items": [
      {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"},
      {"ip": "1.2.3.5", "port": 80, "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
      {"ip": "1.2.3.6", "port": 12345, "banner": "garbage data"}
    ]
  }'
# 第三条返回 "protocol":"unknown"，不报错
```

---

## 生产级部署说明

### 安全性

- **非 root 运行**：容器以 `banneruser:10001` 用户运行
- **只读文件系统**：Server 容器 `read_only: true`，仅 `/tmp` 可写
- **权限收紧**：`cap_drop: ALL` + `no-new-privileges:true`
- **端口收敛**：MySQL 不对外暴露，仅容器内部网络 `banner-net` 访问

### 健康检测

- MySQL：`mysqladmin ping` 真实健康检测，`start_period: 15s`
- Server：`curl -sf http://localhost:8080/health` 应用级检测
- Server 依赖 MySQL：`condition: service_healthy`，而非仅 `depends_on`

### 镜像构建

- 多阶段构建：`golang:1.26-alpine`（编译）→ `alpine:3.21`（运行）
- `CGO_ENABLED=0` 静态编译
- `-ldflags="-s -w"` 去除调试符号
- `-trimpath` 去除编译路径信息
- `go mod verify` 依赖校验

### 规则解耦

- 指纹规则全部定义在 `rules/fingerprints.yaml` 中
- 编译时通过 `go:embed` 内嵌，运行时无需外部文件
- 修改规则只需编辑 YAML，重新 `docker-compose build` 即可生效
- 规则字段：`keywords`（关键词）、`banner_regex`（匹配正则）、`version_regex`（版本提取）、`os_regex`（OS 提取）、`priority`（优先级）

---

## 运行测试

```bash
go test ./... -v
# 10 个测试用例覆盖：
#   - SSH (OpenSSH)
#   - HTTP (nginx, Apache, Jetty)
#   - MySQL, Redis, FTP (vsftpd)
#   - 空 Banner / 无匹配 / 批量 / unknown 不崩溃
```

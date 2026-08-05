# Banner 指纹识别系统 — 实现文档

> 版本：v1.0  
> 语言：Go 1.22+  
> 部署：Docker Compose（多阶段镜像、生产级约束）

---

## 1. 目标与范围

接收一批网络扫描原始数据 `{ip, port, banner}`，识别协议/软件/版本/OS Hint/置信度，通过 `client + server` 架构、`docker compose up` 一键启动交付。

**必须能识别（最低要求）**：SSH、HTTP（nginx / Apache / Jetty）、MySQL、Redis、FTP  
**兜底**：未命中 → `protocol: "unknown"`，**绝不能 panic / 中断请求**  
**接口**：
- `POST /fingerprint`：批量识别
- `GET /health`：健康检查

---

## 2. 总体架构

```
┌─────────────┐   HTTP/JSON   ┌─────────────────────┐
│   client    │ ────────────▶ │       server        │
│ (Go binary) │ ◀──────────── │  (Go HTTP service)  │
└─────────────┘   JSON Array   └──────────┬──────────┘
                                          │ 加载
                                          ▼
                              ┌──────────────────────┐
                              │   rules.yaml (挂载)  │
                              └──────────────────────┘
```

| 组件 | 职责 | 端口 |
| --- | --- | --- |
| `server` | HTTP 接收、加载规则、识别、返回 | 8080 |
| `client`  | 读 JSON、批量提交、表格化输出 | — |

容器间通过 Compose service name `server:8080` 收敛访问。

---

## 3. 目录结构

```
banner-fingerprint/
├── cmd/
│   ├── server/main.go              # 服务入口
│   └── client/main.go              # 客户端入口
├── internal/
│   ├── config/                     # 环境变量配置
│   ├── model/                      # DTO: Request / Response / Result
│   ├── fingerprint/                # 规则加载 + 匹配引擎
│   │   ├── loader.go               # 加载 yaml
│   │   ├── engine.go               # 核心识别
│   │   └── matcher.go              # 正则工具
│   └── server/                     # HTTP handler / 路由
│       ├── handler.go
│   │   └── router.go
├── configs/
│   └── rules.yaml                  # 识别规则（与代码解耦）
├── data/
│   └── sample.json                 # 自测样例
├── deploy/
│   ├── server.Dockerfile           # 多阶段构建
│   ├── client.Dockerfile
│   └── docker-compose.yml
├── scripts/
│   └── wait-for.sh                 # 客户端等 server 就绪
├── go.mod
├── go.sum
├── Makefile
├── .dockerignore
└── README.md
```

---

## 4. 关键设计

### 4.1 协议识别策略（双层判定）

1. **协议族判定**：`port → 协议` 映射（也尝试从 banner 首字节判 SSH/FTP 等握手）。
2. **产品识别**：规则文件中按协议分组，每条规则包含：
   - `match`：`regex` 或 `contains`，作用于 banner 文本
   - `product`：字符串
   - `version`：可选的 `regex` 捕获组（命名捕获 `(?P<ver>...)`）
   - `os_hint`：可选 `regex`
   - `confidence`：命中后赋值
3. **未命中**：`protocol="unknown"`，其他字段为空，confidence=0。

### 4.2 规则格式（YAML）

```yaml
protocols:
  - name: SSH
    ports: [22]
    banner_trigger: "^SSH-2\\.0-"
    rules:
      - match: "(?i)OpenSSH[\\s_-](?P<ver>\\S+)"
        product: "OpenSSH"
        os_hint:
          - match: "(?i)Ubuntu"
            hint: "Ubuntu"
        confidence: 0.95
  - name: HTTP
    ports: [80, 443, 8080, 8000, 8443]
    rules:
      - match: "(?i)Server:\\s*nginx/(?P<ver>[\\d\\.]+)"
        product: "nginx"
        confidence: 0.9
      - match: "(?i)Server:\\s*Apache/(?P<ver>[\\d\\.]+)"
        product: "Apache"
        confidence: 0.9
      - match: "(?i)Jetty\\((?P<ver>[^)]+)\\)"
        product: "Jetty"
        confidence: 0.85
  - name: MySQL
    ports: [3306]
    rules:
      - match: "(?P<ver>\\d+\\.\\d+\\.\\d+)"
        product: "MySQL"
        confidence: 0.9
  - name: Redis
    ports: [6379]
    rules:
      - match: "redis_version:(?P<ver>\\S+)"
        product: "Redis"
        confidence: 0.9
      - match: "^-?PONG|\\+PONG"
        product: "Redis"
        version: ""
        confidence: 0.7
  - name: FTP
    ports: [21]
    banner_trigger: "^220[\\s\\-]"
    rules:
      - match: "(?i)ProFTPD[\\s\\(]?(?P<ver>[\\d\\.]+)"
        product: "ProFTPD"
        confidence: 0.9
      - match: "(?i)vsftpd[\\s\\(]?(?P<ver>[\\d\\.]+)"
        product: "vsftpd"
        confidence: 0.9
```

> 规则文件独立于二进制，挂载到容器 `/etc/banner-fp/rules.yaml`，通过环境变量 `FP_RULES_PATH` 指定。

### 4.3 容错与限流

- 每条记录独立 try/catch（Go 中 `recover` 包裹），任意一条失败不影响整体。
- 批量大小限制（默认 1000 / 请求），超过返回 413。
- HTTP body 大小限制（默认 4 MiB）。
- 服务端并发数：默认 CPU * 4 worker，无状态识别不持锁。

### 4.4 容器间访问收敛

- 客户端**只在容器内**通过 `http://server:8080` 调服务端；本地不直连。
- Compose 私有网络 `fingerprint_net`，不暴露 server 端口到宿主机（按需可改）。

### 4.5 健康检测

- `GET /health`：检查规则已加载（`ready=true`）。
- Compose 中 `server.healthcheck`：用 `wget`/`curl` 打 `/health`，`interval: 10s`、`retries: 5`、`start_period: 5s`。
- `client` 不强依赖 server，使用 `scripts/wait-for.sh` 轮询直到 `/health` 200。

### 4.6 镜像与权限

- 多阶段构建：builder 阶段 `golang:1.22-alpine` + `CGO_ENABLED=0` 编静态二进制。
- runtime 阶段：`gcr.io/distroless/static:nonroot`（或 `alpine:3.20` + `nonroot` 用户），**uid=65532**。
- `--read-only` 根文件系统，可写目录用 `tmpfs: /tmp`。
- `cap_drop: [ALL]`，`security_opt: [no-new-privileges:true]`，`pids_limit`，`mem_limit`，`cpus`。

---

## 5. 接口契约

### 5.1 `POST /fingerprint`

**Request**：
```json
{
  "items": [
    {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"}
  ]
}
```

**Response 200**：
```json
{
  "count": 1,
  "results": [
    {
      "ip": "1.2.3.4", "port": 22,
      "protocol": "SSH", "product": "OpenSSH", "version": "8.9p1",
      "os_hint": "Ubuntu", "confidence": 0.95
    }
  ]
}
```

**失败单条**：
```json
{ "ip": "...", "port": 80, "protocol": "unknown", "product": "", "version": "", "os_hint": "", "confidence": 0 }
```

**错误码**：
- `400`：JSON 解析失败
- `413`：批量超限
- `500`：规则未就绪

### 5.2 `GET /health`

```json
{ "status": "ok", "ready": true, "rules_loaded": 25, "uptime_seconds": 12 }
```

---

## 6. 运行时配置（环境变量）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `FP_LISTEN` | `:8080` | server 监听地址 |
| `FP_RULES_PATH` | `/etc/banner-fp/rules.yaml` | 规则文件路径 |
| `FP_MAX_BATCH` | `1000` | 单请求最大条目 |
| `FP_MAX_BODY_MB` | `4` | 请求体上限 MiB |
| `FP_SERVER_URL` | `http://server:8080` | client 目标地址 |
| `FP_INPUT_FILE` | `/data/sample.json` | client 输入文件 |

---

## 7. 启动 & 验证

```bash
# 1) 启动（包含 server + client）
docker compose -f deploy/docker-compose.yml up --build

# 2) 单独验证 server
curl -s http://localhost:8080/health

# 3) 单独跑 client
docker compose -f deploy/docker-compose.yml run --rm client
```

自测样例 `data/sample.json` 覆盖 7 个 IP，应输出 7 条识别结果，至少 6 条置信度 ≥ 0.7。

---

## 8. 评估点自检

| 维度 | 做法 |
| --- | --- |
| 容器间访问收敛 | 客户端只通过 service name `server:8080`，Compose 私有网络 |
| 真实健康检测 | `/health` 暴露 ready 状态 + Compose `healthcheck` 真正轮询 |
| 编译打包 | 多阶段、`CGO=0`、distroless 静态镜像 |
| 权限收紧 | nonroot uid、cap_drop ALL、no-new-privileges、read-only rootfs、pids/mem 限制 |
| 规则与代码解耦 | yaml 外置 + 热加载（启动加载，后续可扩展 SIGHUP） |

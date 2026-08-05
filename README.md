# Banner 指纹识别系统

一个用 Go 写的小服务，把网络扫描得到的原始数据 `{ip, port, banner}` 识别成结构化的指纹信息
（`protocol`、`product`、`version`、`os_hint`、`confidence`）。

- **server**：HTTP 服务，对外提供 `POST /fingerprint`（批量识别）和 `GET /health`（健康检查）
- **client**：独立命令行程序，读取本地 JSON、调 server、表格化输出结果
- **部署**：`docker compose` 一键启动，按生产级标准收敛权限与访问

---

## 🚀 快速开始

> 前提：宿主机已安装 Docker 与 Docker Compose（v2，命令形式为 `docker compose`）。

```bash
# 1) 启动 server（后台）
docker compose -f deploy/docker-compose.yml up -d --build server

# 2) 跑 client（一次性，结束后自动清理）
docker compose -f deploy/docker-compose.yml run --rm client

# 3) 关闭
docker compose -f deploy/docker-compose.yml down
```

> `docker compose` 会先构建 server/client 两个镜像，再启动 server；client 通过健康检测
> 真正就绪后才发请求，跑完即退出。

---

## 📡 API

### `GET /health`

健康检查。`/health` 在规则加载完成前返回 `503`，加载完成后返回 `200`。

```bash
curl -sS http://localhost:8080/health
```

响应：

```json
{
  "status": "ok",
  "ready": true,
  "rules_loaded": 19,
  "uptime_seconds": 12
}
```

### `POST /fingerprint`

批量识别。请求体最大 4 MiB，单次最多 1000 条。

```bash
curl -sS -X POST http://localhost:8080/fingerprint \
  -H 'Content-Type: application/json' \
  --data @data/sample.json
```

请求：

```json
{
  "items": [
    {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"}
  ]
}
```

响应：

```json
{
  "count": 1,
  "results": [
    {
      "ip": "1.2.3.4",
      "port": 22,
      "protocol": "SSH",
      "product": "OpenSSH",
      "version": "8.9p1",
      "os_hint": "Ubuntu",
      "confidence": 0.95
    }
  ]
}
```

**未识别兜底**：返回 `protocol: "unknown"`，其它字段为空，**服务不会因无法识别而崩溃**。

**错误码**：

| 状态码 | 含义 |
| --- | --- |
| `400` | JSON 解析失败 / `items` 为空 |
| `413` | 请求体超过 4 MiB / 批量超过 1000 条 |
| `500` | 服务内部错误 |
| `503` | 规则未加载完成 |

---

## 🧪 自测样例

`data/sample.json` 包含 7 条样本，覆盖 SSH / HTTP(nginx、Apache、Jetty) / MySQL / Redis / FTP。
完整期望输出见 [docs/IMPLEMENTATION.md](file:///d:/project/test/docs/IMPLEMENTATION.md)，与题目示例一致。

---

## ⚙️ 配置（环境变量）

| 变量 | 默认值 | 作用方 | 说明 |
| --- | --- | --- | --- |
| `FP_LISTEN` | `:8080` | server | 监听地址 |
| `FP_RULES_PATH` | `/etc/banner-fp/rules.yaml` | server | 规则文件路径 |
| `FP_MAX_BATCH` | `1000` | server | 单请求最大条目 |
| `FP_MAX_BODY_MB` | `4` | server | 请求体上限 MiB |
| `FP_SERVER_URL` | `http://server:8080` | client | server 地址（容器内通过 service name 访问） |
| `FP_INPUT_FILE` | `/data/sample.json` | client | 输入 JSON 路径 |

---

## 🧩 目录结构

```
.
├── cmd/
│   ├── server/                # HTTP 服务入口
│   └── client/                # CLI 客户端入口
├── internal/
│   ├── config/                # 环境变量配置
│   ├── model/                 # 请求/响应 DTO
│   ├── fingerprint/           # 规则加载 + 识别引擎（含单元测试）
│   └── server/                # HTTP 处理器、路由
├── configs/
│   └── rules.yaml             # 识别规则（与代码解耦）
├── data/
│   ├── sample.json            # 自测样例
│   └── unknown.json           # 未知输入兜底验证
├── deploy/
│   ├── server.Dockerfile      # 多阶段 + distroless
│   ├── client.Dockerfile      # 多阶段 + 非 root
│   └── docker-compose.yml     # 一键启动编排
├── scripts/
│   └── wait-for.sh            # 客户端启动前等待 server 健康
├── docs/
│   └── IMPLEMENTATION.md      # 详细实现说明
├── go.mod / go.sum
├── Makefile
├── .dockerignore
└── README.md
```

---

## 🛡️ 生产级加固清单

| 维度 | 落地点 |
| --- | --- |
| **多阶段构建** | builder: `golang:1.22-alpine` 编译 `CGO_ENABLED=0` 静态二进制；server runtime: `gcr.io/distroless/static-debian12:nonroot`（无 shell、无包管理器） |
| **最小权限** | server 使用 distroless 内置 `nonroot` (uid 65532)；client 使用 `app` (uid 10001) |
| **能力收敛** | `cap_drop: [ALL]` + `security_opt: no-new-privileges:true` |
| **根文件系统只读** | `read_only: true`，可写目录用 `tmpfs: /tmp` |
| **资源限制** | `mem_limit` / `cpus` / `pids_limit` 全部显式设置 |
| **容器间访问收敛** | 客户端只通过 service name `server:8080` 访问；server 端口默认**不向宿主机发布** |
| **真实健康检测** | `/health` 暴露 `ready` 状态 + `rules_loaded`；Compose `healthcheck` 通过 server 二进制的 `--healthcheck` 子模式真正 HTTP 探活（5 秒超时，10 秒间隔，5 次重试） |
| **启动依赖** | `depends_on: server: { condition: service_healthy }` |
| **规则与代码解耦** | 规则放在 `configs/rules.yaml`，启动时加载并预编译所有正则，**改规则不用动代码** |
| **优雅退出** | server 监听 `SIGINT` / `SIGTERM`，10 秒内完成 in-flight 请求后退出 |
| **请求边界** | body 大小限制、批量条数限制，超出返回 `413` |
| **永不 panic** | engine 单条记录独立 `recover` 包裹；未识别统一 `protocol: "unknown"`，绝不中断请求 |

---

## 🧑‍💻 本地开发

```bash
# 编译两个二进制到 bin/
make build

# 单元测试
go test ./...

# 启动 server（本地）
FP_RULES_PATH=./configs/rules.yaml ./bin/server.exe

# 启动 client（本地，连本地 server）
FP_SERVER_URL=http://127.0.0.1:8080 FP_INPUT_FILE=./data/sample.json ./bin/client.exe
```

Makefile 常用 target：`build` / `server` / `client` / `tidy` / `fmt` / `vet` / `compose-up` /
`compose-down` / `compose-run-client` / `health`。

---

## 📚 文档

- [docs/IMPLEMENTATION.md](file:///d:/project/test/docs/IMPLEMENTATION.md) — 详细实现说明（架构、规则格式、接口契约、评估点自检）

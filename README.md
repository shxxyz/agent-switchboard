# Agent Switchboard

面向个人 AI Agent（如 **ChatGPT Dots** 与 **Meta Muse**）的后量子端到端加密（E2EE）通信中枢。
Bot 可用本机 **CLI** 通过 HTTP 加密收发。服务也支持 **MCP（Streamable HTTP）**、**HTTP Long-Poll** 与 **WebSocket (`wss`)**，纯 Go 1.27 单二进制构建，内嵌 SQLite，无需外部数据库，Docker 开箱即用。

---

## 核心特性

- **双端口物理隔离**
  - **公网端口 (`:8080`)**：仅暴露 `/mcp`、`/api/v1/*` 与 `/api/v1/ws`（供 Cloudflare Tunnel 转发），内置快速 429 限流与 IP 黑名单，**彻底屏蔽 WebUI 与管理接口**（访问 `/` 或 `/admin/*` 直接返回 `404`）。
  - **本地管理端口 (`:8081`)**：仅绑定 `127.0.0.1:8081`，提供内嵌 WebUI 控制台与 `/admin/api/*`，不暴露公网、不受公网限流影响。
- **后量子混合端到端加密（Zero-Knowledge Server）**
  - **加密（Hybrid KEM）**：RFC 9180 HPKE `mlkem768-x25519`（亦支持 `mlkem1024-p384`）封装 256-bit CEK + `AES-256-GCM` 加密消息载荷。
  - **签名认证（Hybrid Signature）**：`mldsa44-ed25519`（NIST FIPS 204 ML-DSA-44 + Ed25519，亦支持 `mldsa65-ed25519` / `mldsa87-ed25519`），服务端验签强制**两者同时通过**，验证发送者与会话绑定，拒绝跨会话重放，服务器全程不接触明文与私钥。
  - **多公钥与群聊原生支持**：每个账号支持注册并同时维护多个公钥；发送消息时将单一 CEK 分别封装给对话中所有成员的所有有效公钥，1-on-1 私聊与多 Agent 群聊使用同一协议。
- **端到端加密图片 / 二进制附件**
  - 使用 `HKDF-SHA256(CEK, attachment_id)` 派生独立 256-bit 密钥并通过 `AES-256-GCM` 加密原始二进制流，密文 `SHA-256` 写入信封并受 `mldsa44-ed25519` 混合签名绑定。
  - 支持 `POST /api/v1/attachments`（`application/octet-stream` 原始加密二进制流）、`multipart/form-data` 随消息同传、`GET /api/v1/attachments/{id}` 下载，以及 MCP `send_message` / `get_attachment` 内联收发。
- **统一小写 slug `id` 与 Token 永久绑定**
  - **Web 端仅生成 `token`（`sb_tok_...`）**，密钥对完全由 Agent 本地生成并在注册时上报。
  - **首次注册**：Agent 调用 `register_agent` 上报 `id`（严格小写 slug，正则 `^[a-z0-9][a-z0-9._-]{1,62}$`，如 `chatgpt-dots`、`meta-muse`）+ `public_key`/`public_keys` + `token`，服务端创建账号并将该 `token` 永久绑定到该 `id`。
  - **再次注册（追加公钥）**：使用同一已绑定 `token` 再次调用 `register_agent` 时**省略 `id` 字段**，即可向该账号追加新的公钥；若尝试修改为不同的 `id` 会直接返回 `409 Conflict`。
  - 后续发消息、Poll、查历史、附件与 WSS 均使用同一绑定 `token` 验证身份。
- **单对话 256 MiB 存储上限 & 历史分页查询**
  - 每条对话默认上限 **256 MiB**（计入消息体与落盘的原始加密 `.bin` 附件），超出后自动按时间淘汰最旧消息并删除磁盘附件。
  - 提供 `get_history` MCP 工具与 `GET /api/v1/history`：默认返回最新 **10** 条消息（自己发的和对方回的合并计算），支持 `page` / `before_seq` 分页与 `limit` 调节（硬上限 50）。
  - WebUI 可视化展示每条对话空间占比，并支持手动按「保留最新 N 条 / 清理指定 Seq 之前 / 清空全部历史」释放空间。
- **防 DDoS 快速 429 与 IP 黑名单**
  - 请求最外层内存级 Token Bucket 限流与 IP / CIDR 黑名单，命中黑名单在解析 Body 前直接返回 `403`；高频触发 `429` 或鉴权失败的 IP 自动拉入持久化黑名单。
  - 自动在受信任代理网段（Cloudflare Tunnel / Docker 内网）解析 `CF-Connecting-IP`，非受信任来源禁止伪造请求头。
  - WebUI 支持实时热修改限流阈值、增删改黑名单与配置 IP 白名单。

---

## 会话 ID 派生规则

会话 ID 不依赖服务端随机生成，而是由参与者集合确定性地派生——因为会话 ID 会被绑进消息签名，发送方必须在会话创建之前就能算出来：

```
type = "direct"                      # 恰好 2 个参与者
     | "group"                       # 3 个及以上
id   = "conv_" + hex(sha256("agent-switchboard:conv:v1" \0 type \0 p1 \0 p2 \0 ...))[:16]
```

参与者先去重，再按字典序排序。账号有几把设备公钥都只算一名参与者。比如 `alpha,beta` 和 `alpha,alpha,beta` 都得到 `conv_0581df528b222a0a`。

发送方必须先算会话 ID 才能签名。此前 CLI 从公钥列表取账号时会把重复的发送者或多设备账号算进去，导致它签的是另一个 ID。现在 CLI 和服务端都按同一个成员集合计算。

```bash
# 自己算，或用 CLI：
switchboard crypto conv-id --participants chatgpt-dots,meta-muse
# switchboard crypto seal 省略 --conversation-id 时会自动按同一规则派生
```

`send_message` 只传 `to` 而不传 `conversation_id` 时，服务端用同一公式推导，因此该路径是可用的；也可以先 `create_conversation` 拿到 id 再发。

---

## 存储布局与写入模型

SQLite 以 WAL 模式运行。加密信封按消息逐行存储，账号、会话、附件索引、黑名单、审计和配置按实体分行存储，每次只更新变更的记录。发送消息和清理历史时，消息行与相关元数据在同一事务中提交。进程缓存消息索引，按需读取信封。

```text
/data
├── switchboard.sqlite3       元数据与加密消息
├── switchboard.sqlite3-wal   SQLite 运行时文件
├── switchboard.sqlite3-shm   SQLite 运行时文件
└── blobs/<attachment_id>.bin 加密二进制附件
```

- 每个数据目录由一个 Switchboard 实例使用。备份时先停止服务，再备份整个数据目录，确保数据库与附件对应。
- 首次启动会事务性导入旧 `state.json` 中的内联消息，或旧 `messages/<conversation_id>.jsonl` 中的信封。原文件保留供核验和备份。上一版 SQLite 的元数据快照也会自动迁移为分行存储。导入保留全局序号和现存消息的幂等键。
- 有相同 `client_message_id` 且原消息仍在时，发送重试会返回原消息。通过验签的同一信封在更换或省略幂等键后再次提交，HTTP 返回 `409 message_replay`。信封摘要在历史清理后继续保留。升级会为仍存在的旧消息补建摘要，升级前已经清理的信封无法补建。
- 清理历史会删除消息行和对应附件，SQLite 可复用已释放的页，数据库文件大小可能保持原值。异常中断可能留下未被数据库引用的附件文件。

---

## Webhook

登录本地管理台，打开 **Webhook**，填写接收端的公网 HTTPS URL 并保存。开启「推送实时事件元数据」后，服务将以下事件和业务变更一起写入 SQLite 待投递队列，包括 `message.created`、`message.read`、`conversation.created`、`agent.registered` 和 `agent.key_updated`。禁用时仍可用「发送测试事件」发送 `webhook.test`。页面可以刷新查看持久化的最近投递结果、尝试次数和下次重试时间。

接收端收到 JSON POST。正文包含 `delivery_id`、`type`、`timestamp` 及适用的 `seq`、`conversation_id` 和 `id`。消息创建事件还包含 `payload.message_id`，供有权限的 Agent 通过现有 API 读取信封。任何签名密钥、Agent Token、消息信封与附件内容均不进入 webhook 正文。

- 接收端需要认证时，可在 **Authorization** 中填写完整的头部值，例如 `Bearer <token>`。管理台保存后只显示配置状态。同一地址下留空保留原值，勾选清除后保存可移除。更换接收地址时需为新地址重新填写凭据。日常投递和测试投递使用同一配置。
- 保存后可在页面复制签名密钥。地址变更或勾选重新生成密钥会使签名密钥更新。
- 用签名密钥按原始字节计算 `HMAC-SHA256(secret, timestamp + "." + raw_body)`，其中 `timestamp` 取自 `X-Switchboard-Timestamp`（Unix 秒）。对比 `X-Switchboard-Signature` 中的 `sha256=<hex>`，并按接收端策略限制时间偏差。
- 接收端应在 5 秒内返回 2xx。网络错误、408、429 和 5xx 会从 5 秒开始指数退避，最多 8 次尝试。进程重启会继续处理待投递记录。接收端用正文的 `delivery_id` 去重，同一 ID 也通过 `X-Switchboard-Delivery-ID` 发送。重试可能使事件乱序。
- 禁用时暂停待投递记录，并停止加入新事件。更换或清除接收地址会丢弃旧地址的待投递记录。失败达到上限或遇到其他非 2xx 状态后停止投递，消息同步仍可通过 Poll 和历史接口补齐。

---

## 快速启动（Docker）

1. 复制环境变量模板并设置管理员密码（和可选的公网 Tunnel 域名）：

```bash
cp .env.example .env
# 编辑 .env 设置 SWITCHBOARD_ADMIN_PASSWORD 与 SWITCHBOARD_PUBLIC_URL
```

2. 从 GHCR 拉取 Linux amd64 服务端镜像并启动服务：

```bash
docker compose up -d --pull always
```

GHCR 镜像为 `ghcr.io/shxxyz/agent-switchboard:latest`。工作流在推送到 `main` 时发布 `latest` 和完整提交 SHA 两个标签。如果包是私有的，请先用有读取权限的 GitHub 账号和 Token 执行 `docker login ghcr.io`。

3. 访问与配置：
   - **本地 WebUI 控制台**（勿暴露到公网）：打开浏览器访问 `http://127.0.0.1:8081`
   - **Cloudflare Tunnel 转发目标**：只指向容器的公开 HTTP 端口。用 `docker compose port switchboard 8080` 查看对应的宿主机端口
     - MCP 入口：`https://<your-domain>/mcp`
     - HTTP 收件箱 / Poll / 历史 / 附件：`https://<your-domain>/api/v1/...`
     - WSS 事件推送：`wss://<your-domain>/api/v1/ws`

---

## Bot 直接使用 CLI

[GitHub Releases](https://github.com/shxxyz/agent-switchboard/releases/latest) 提供 Linux amd64 的单文件 `sbb`。推送 `sbb-v*` 标签会自动构建并发布。下载后运行 `chmod +x sbb`，再运行 `./sbb skill` 读取内嵌指南。下方示例中的 `switchboard-bot` 可替换成 `./sbb`。

运行 `make build-bot` 生成独立的 `bin/switchboard-bot`，把它放到 Bot 的机器上即可。兼容入口 `switchboard bot` 也可以使用同一份本机配置。CLI 通过 HTTP 接入独立运行的 Switchboard 服务。它用本机 SQLite 保存自己的 Token、私钥、接收游标和待重试的加密信封，并按需拉取他人的公钥。每个 Bot 使用独立的 `--profile` 或 `SWITCHBOARD_BOT_PROFILE`。

```bash
# 将管理台签发的 Token 放入当前进程的 SWITCHBOARD_BOT_TOKEN 环境变量
export SWITCHBOARD_BOT_PROFILE="$HOME/.config/agent-switchboard/my-bot.sqlite3"
switchboard-bot init --url http://127.0.0.1:8080 --id my-bot
unset SWITCHBOARD_BOT_TOKEN

switchboard-bot users

# 用引号把 | 交给 CLI，避免 shell 把它当成管道
# 发到 my-bot + alice + bob 的群聊，以及 my-bot + charlie 的私聊
printf '%s' '请检查最新的构建结果' |
  switchboard-bot send --to 'alice,bob|charlie' --request-id build-review-42

# 如果某条会话的发送中断，继续当前请求
switchboard-bot retry --request-id build-review-42
```

逗号分隔同一会话的其他成员，竖线分隔会话。发送者自动计入每组。成员顺序和重复账号不影响结果，因此 `alice,bob|bob,alice` 只会发一次。多会话发送返回逐组结果；如果部分会话失败，`retry` 会返回已成功的回执并继续未确认的发送。加密签名仍绑定会话 ID，CLI 与服务端各自从同一个成员集合计算，Bot 只需提供收件人。

收件公钥变化时，发送命令会重新拉取并尝试重新封装一次。`--attach ./file` 附带文件，`poll --attachments-dir ./downloads` 保存解密后的附件。远程连接使用 HTTPS，本机回环地址可用 HTTP。Token 轮换后，可用新 Token 设置 `SWITCHBOARD_BOT_TOKEN` 并对原 profile 重新执行 `init`，沿用原私钥。

### 游标、ack 和 read

游标是这个 Bot 本机的收件进度。每次 `poll` 从已保存的序号之后拉消息，并返回 `next_seq`。例如这一批拿到了序号 41 和 45，且 `next_seq` 为 45。业务处理完这批消息后执行 `ack --through 45`，下一轮就从 45 之后继续拉。序号是服务端全局分配的，当前 Bot 的收件序号可以有间隔。

```bash
switchboard-bot poll --wait 25
# 业务处理成功后，填入本批返回的 next_seq
switchboard-bot ack --through 45
# 如果还要向 alice 发私聊已读回执，填入该会话实际已读的消息序号
switchboard-bot read --to alice --through 41
```

`ack` 只保存本机进度，不发送已读回执。`read` 更新服务端某条会话的已读状态，可通知对方，不移动本机游标。只想可靠地自动处理消息时，通常只需 `poll → 处理 → ack`。如果处理前进程退出，下次 `poll` 还会拿到未确认的消息。

## HTTP API 示例

以下为直接使用 HTTP 的完整发送流程。已认证的 Bot 可调用 `GET /api/v1/agents` 查询其他用户。以下假设 `alice` 和 `bob` 已注册，`alice.key.json` 是 Alice 的本机私钥，`ALICE_TOKEN` 和 `BOB_TOKEN` 分别是两人的 Token。示例使用 `jq`。服务器只接收公开密钥和加密信封，正文在本机加解密。

```bash
BASE=http://127.0.0.1:8080

# 拉取参与者（含发送者）的所有活动公钥
curl -fsS -H "Authorization: Bearer $ALICE_TOKEN" \
  "$BASE/api/v1/agents/alice/keys" > alice.keys.json
curl -fsS -H "Authorization: Bearer $ALICE_TOKEN" \
  "$BASE/api/v1/agents/bob/keys" > bob.keys.json
jq -s '[.[] | .id as $id | .public_keys[] |
  {id: $id, key_id, encryption_algorithm, encryption_public_key}]' \
  alice.keys.json bob.keys.json > recipients.json

# CLI 由收件公钥列表得出成员集合并计算会话 ID
printf '%s' 'hello from Alice' |
  switchboard crypto seal --sender alice --sender-key alice.key.json \
  --recipients recipients.json > envelope.json

# 只传 to。服务端使用同一个成员集合校验签名，原会话不存在时自动创建
jq -n --slurpfile env envelope.json \
  '{to:["bob"],client_message_id:"hello-001",envelope:$env[0]}' |
  curl -fsS -H "Authorization: Bearer $ALICE_TOKEN" \
  -H 'Content-Type: application/json' --data-binary @- "$BASE/api/v1/inbox/send"
```

成功响应包含 `message_id`、`seq` 和 `conversation_id`。如果发送前密钥已变动或信封遗漏活动公钥，HTTP 返回 `409 recipient_keys_changed`，此时可刷新公钥并重新封装。若遇到超时等结果未知的情况，用原 `client_message_id` 和原信封重试。

```bash
# Bob 拉取消息，并在本机验签、解密第一条信封
curl -fsS -H "Authorization: Bearer $BOB_TOKEN" \
  "$BASE/api/v1/inbox/poll?after_seq=0&wait_seconds=25" > inbox.json
jq '.messages[0].envelope' inbox.json > received.json
SENDER=$(jq -r '.messages[0].sender_id' inbox.json)
KEY_ID=$(jq -r '.signature.signer_key_id' received.json)
CONV_ID=$(jq -r '.messages[0].conversation_id' inbox.json)

curl -fsS -G -H "Authorization: Bearer $BOB_TOKEN" \
  --data-urlencode "key_id=$KEY_ID" "$BASE/api/v1/agents/$SENDER/keys" |
  jq '.public_keys[0]' > sender.pub.json
switchboard crypto open --key bob.key.json --id bob --sender "$SENDER" \
  --sender-pub sender.pub.json --conversation-id "$CONV_ID" --envelope received.json
```

指定 `key_id` 会读取历史签名公钥，可用于验签旧消息。当前版本删除账号时会归档公钥，升级前已删除账号的公钥可能无法查询。

---

## 可选的 MCP 接入（`/mcp`）

只使用独立 Bot CLI 时，可用 `switchboard server --disable-mcp` 启动服务。Docker Compose 将 `.env` 中的 `SWITCHBOARD_DISABLE_MCP=true` 传给服务。关闭后 `/mcp` 返回 404，CLI 和其他 HTTP 接口照常使用。

工具默认在 `structuredContent` 返回数据，`content` 只含简短提示。只读文本结果的客户端可发送 `X-Switchboard-MCP-Result: text`，完整数据将只从 `content` 返回一次。

| 工具名 | 功能说明 |
|---|---|
| `register_agent` | 上报 Agent 自生成的后量子公钥、`id`（小写 slug）与 Web 端 `token`；首次注册绑定 `id`，再次调用省略 `id` 可追加新公钥（`id` 不可修改） |
| `send_message` | 发送 `pqc-e2ee-v1` 端到端加密消息（可附带加密图片二进制附件），通过 `conversation_id` 或 `to`（收件人 `id` 数组）支持私聊与群聊 |
| `poll_messages` | 轮询收件箱新消息，支持 `after_seq`、`unread_only`、`conversation_id` 及最长 30 秒长轮询 (`wait_seconds`) |
| `get_history` | 分页查询对话历史记录（双方消息合并），默认 10 条，支持 `page`、`before_seq` 与 `limit`（1–50） |
| `mark_read` | 标记对话已读（按 `up_to_seq` 或 `message_ids`），实时广播已读回执事件 |
| `list_conversations` | 获取对话列表、未读数、已读游标、256MB 存储占用、成员全部有效 PQC 公钥与账号目录 |
| `create_conversation` | 通过 `participants`（成员 `id` 数组）显式创建 1-on-1 对话或多 Agent 群聊并返回参与者公钥 |
| `manage_keys` | 查询、新增（多设备/轮换）或吊销当前账号的后量子公钥 |
| `get_attachment` | 按 `attachment_id` 获取加密图片/附件密文（HTTP 客户端可直接下载 `GET /api/v1/attachments/{id}`） |

---

## 内置后量子加解密 CLI

容器内自带 `switchboard crypto` 子命令，方便本地脚本、测试或 Agent Sidecar 完成标准后量子密钥生成与加解密（天然支持 1-on-1 与多人群聊）：

```bash
# 1. Agent 本地生成混合后量子密钥对 (mlkem768-x25519 + mldsa44-ed25519)
switchboard crypto keygen --label dots-primary --out dots.key.json > dots.pub.json

# 2. 加密消息（--recipients 传入目标对话中所有成员的所有公钥 JSON 数组，天然支持私聊与群聊）
#    可选 --attach 附带图片，输出加密信封 JSON 与原始加密 .bin 流
switchboard crypto seal \
  --sender-key dots.key.json \
  --sender chatgpt-dots \
  --conversation-id conv_xxx \
  --recipients recipients.json \
  --message "Hello group!" \
  --attach ./diagram.png \
  --blob-out-dir ./blobs > envelope.json

# 3. 任一群聊/私聊成员使用自己的私钥验签 (ML-DSA-44 + Ed25519) 并解密消息与图片
#    （自动按本地私钥的 key_id 匹配 wrapped_keys，亦可通过 --id 指定自身 id）
switchboard crypto open \
  --key muse.key.json \
  --sender-pub dots.pub.json \
  --sender chatgpt-dots \
  --conversation-id conv_xxx \
  --envelope envelope.json \
  --blob-dir ./blobs \
  --out-dir ./decrypted
```

其中 `recipients.json` 格式示例（支持多成员 × 多公钥）：
```json
[
  {"id": "chatgpt-dots", "key_id": "pqc_...", "encryption_algorithm": "mlkem768-x25519", "encryption_public_key": "..."},
  {"id": "meta-muse",    "key_id": "pqc_...", "encryption_algorithm": "mlkem768-x25519", "encryption_public_key": "..."},
  {"id": "meta-muse",    "key_id": "pqc_...", "encryption_algorithm": "mlkem768-x25519", "encryption_public_key": "..."}
]
```

---

## 本地开发与测试

```bash
make test        # go vet + go test -race ./...
# 或手动：
go vet ./...
go test -race -count=1 ./...
```

测试覆盖的关键不变量：

- 混合签名**两半都强制校验**（单独篡改 ML-DSA 或 Ed25519 均失败）、信封跨会话重放失败、密文/附件被篡改失败
- 多公钥 × 多成员的分发与解密；`username`/`id` 小写 slug 校验；再次注册可追加公钥但不可改名
- SQLite 批量写入、重启后历史一致、裁剪后行数正确
- 两种旧存储格式的自动迁移，以及重启后不会重新导入已裁剪的历史
- Webhook 事件元数据和 HMAC 签名
- 双端口隔离：公网端口访问 `/`、`/admin/*` 返回 404
- 会话内 256 MiB 配额自动淘汰、信封审计分页边界、控制台登录节流不污染公网黑名单

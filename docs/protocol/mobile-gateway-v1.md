# Wisle-Cloud 移动端实时网关协议规范（v1）

- **状态**：已冻结（Frozen v1）
- **定位**：一期移动端（`mobile/web` SPA 与 `mobile/android` Kotlin 原生客户端）经 `Wisle-Cloud` 直连云端 Space 的 WebSocket 网关协议**单一真相源**。
- **核心设计**：鉴权层采用 Wisle Bearer JWT；业务帧层**直接复用 ChisaCode v2 的 `dshd.host.rpc.*`、`dshd.git.rpc.*` 与 `dshd.host.mux.*` 帧模型**，实现本地 E2EE 隧道与云端直连的业务层零重写兼容。

---

## 1. 端点与连接鉴权

### 1.1 WebSocket 端点

```text
WSS /mobile/v2/ws
```

可选查询参数仅允许非敏感上下文路由：`?spaceId=<space_id>`（**严禁**将 `token` / `jwt` 放进 URL Query String）。

### 1.2 Bearer JWT 鉴权机制

1. **原生客户端（`mobile/android`）**：
   - 在 WebSocket HTTP Upgrade 请求头携带：
     ```http
     Authorization: Bearer <wisle_access_jwt>
     X-Wisle-Client-Version: 0.4.0
     ```
2. **浏览器 Web SPA（`mobile/web`）**：
   - 因浏览器原生 `WebSocket` API 不允许自定义 `Authorization` 请求头，支持以下两种标准方式之一（按优先级）：
     - 子协议传递：`Sec-WebSocket-Protocol: wisle.v1, bearer.<wisle_access_jwt>`（服务端回选 `wisle.v1`）；
     - 首帧认证：建连后 5 秒内发送 `mobile.auth` 帧 `{ "type": "mobile.auth", "token": "<wisle_access_jwt>", "spaceId"?: "..." }`（在首帧认证完成前拒绝处理任何业务帧）。
3. **鉴权校验与 RBAC 绑定**：
   - 服务端使用统一 JWT 密钥验证签名与过期时间（`exp`）。
   - 解析 `sub` 作为不可伪造的 **`actor_user_id`**；检查目标 `spaceId` 成员权限及角色（`viewer` 仅限只读方法，`member`/`admin`/`owner` 可发起写入与对话）。
   - 鉴权失败直接拒绝握手（HTTP `401` / `403`）或以 WebSocket close code `4001 UNAUTHORIZED` / `4003 RBAC_SPACE_ACCESS_DENIED` 断开。

---

## 2. 帧协议规范（复用 ChisaCode v2 `host` / `git` / `mux`）

网关完全兼容 `dshd-desktop-rpc.ts` 定义的 `DshdInboundMessageSchemas` 与 `DshdOutboundMessageSchemas`，并增补云端上下文握手帧 `mobile.*`：

### 2.1 云端网关握手与 Space 切换帧

#### (1) `mobile.hello_ack`（Server -> Client，鉴权成功后推送）
```json
{
  "type": "mobile.hello_ack",
  "userId": "usr_alice",
  "actorUserId": "usr_alice",
  "executionOwnerId": "usr_alice",
  "spaceId": "spc_personal_01",
  "role": "owner",
  "runtimeState": "running",
  "boundDeviceId": "dev_win_01",
  "protocolVersion": "2.0"
}
```

#### (2) `mobile.space.select`（Client -> Server，切换活跃 Space）
```json
{
  "type": "mobile.space.select",
  "requestId": "req_01J...",
  "spaceId": "spc_team_02"
}
```
服务端校验该用户在目标 Space 的权限后回发 `mobile.hello_ack` 或统一错误帧。

#### (3) `mobile.ping` / `mobile.pong`
双向应用层心跳保活（默认 25s 间隔，75s 超时断连）。

---

### 2.2 Host RPC 帧（`dshd.host.rpc.request` / `dshd.host.rpc.response`）

#### 请求帧（Client -> Server）
```json
{
  "type": "dshd.host.rpc.request",
  "requestId": "rpc_101",
  "method": "session.list",
  "payload": {},
  "spaceId": "spc_personal_01"
}
```

#### 响应帧（Server -> Client）
```json
{
  "type": "dshd.host.rpc.response",
  "payload": {
    "requestId": "rpc_101",
    "ok": true,
    "value": { "items": [...] }
  }
}
```
失败时 `{ "requestId": "rpc_101", "ok": false, "error": "RBAC_SPACE_ACCESS_DENIED: viewer cannot prompt" }`。

#### Host 白名单方法集（严格对齐 `HOST_RPC_METHODS`）
网关仅放行白名单方法，白名单之外一律拒绝并返回 `ok: false`：

- **Host 与目录**：`host.describe`, `host.listDirectory`, `host.createDirectory`（当绑定在线桌面靶机时转发至设备隧道只读/创建目录；纯云端 Space 则操作云端沙箱工作区）
- **会话操作**：`session.list`, `session.search`, `session.create`, `session.history`, `session.projections`, `session.models`, `session.selectModel`, `session.rename`, `session.fork`, `session.prompt`, `session.attachment`, `session.updateQueue`, `session.cancel`, `session.delete`
- **子智能体**：`subagent.list`, `subagent.history`, `subagent.prompt`, `subagent.interrupt`
- **工作区**：`workspace.list`, `workspace.create`, `workspace.rename`, `workspace.delete`, `workspace.insertBefore`, `workspace.insertSessionBefore`, `workspace.archiveSession`, `workspace.unarchiveSession`
- **文件只读预览**：`workspaceFiles.list`, `workspaceFiles.read`, `workspaceFiles.stat`, `workspaceFiles.readImage`（限定 <= 2 MiB、校验图片魔数、禁止 SVG 与路径穿越）
- **管理与配置**：`skill.list`, `agentPreset.list`, `llm.models`, `llm.providers`, `mcpServers.*`, `skillInventory.*`, `pluginInventory.list`, `pluginManager.*`, `settings.describe|update|replace|mutate`, `credentials.describe|set|unset`（**零明文原则：仅返回状态，绝不读出密钥**）
- **命令与审批回复**：`commands/list`, `commands/execute`, `respond`（用于交互回复 `Needs You` / 审批请求）, `dshBots.rpc`（仅安全子集）

#### 弱网与载荷瘦身不变量
1. **`session.list` 投影裁剪**：响应中每个会话的 `projections.values` 仅保留 `title` 与 `sessionListMetadata`，禁止随目录返回全量历史或工具输出。
2. **`session.history` / `subagent.history` 过滤**：服务端必须剔除 `assistant/chunk` 事件，避免数万条流式碎片打爆手机端 30 秒 RPC 超时。

---

### 2.3 Git RPC 帧（`dshd.git.rpc.request` / `dshd.git.rpc.response`）

#### 请求帧（Client -> Server）
```json
{
  "type": "dshd.git.rpc.request",
  "requestId": "git_201",
  "action": "git-status",
  "cwd": ".",
  "payload": {},
  "spaceId": "spc_personal_01"
}
```

#### 响应帧（Server -> Client）
```json
{
  "type": "dshd.git.rpc.response",
  "payload": {
    "requestId": "git_201",
    "ok": true,
    "value": { "branch": "main", "ahead": 0, "behind": 0, "dirty": false }
  }
}
```

#### Git 白名单动作集（严格对齐 `GIT_TUNNEL_HANDLERS`）
- 允许：`git-status`, `git-fetch-status`, `git-pull-request`, `git-init`, `git-diff`, `git-commit`, `git-push`, `git-pull`, `git-create-change-request`, `git-publish`, `git-status-entries`, `git-branch-list`, `git-switch-branch`, `git-create-branch`, `git-stage-patch`, `git-unstage-patch`。
- **明确禁止**：完整文件级 `git-stage`、`git-unstage`、`git-discard`，以及任意 `pty*`、`writeFile`。
- **执行路由**：若当前会话运行在纯云端代码沙箱，由云端 Space Runner 执行并配合 GitHub App 凭证推拉/提 PR；若会话当前绑定了在线桌面靶机，网关将合法 Git 动作经 `device-tunnel-v1` 转发至本机执行。

---

### 2.4 Mux 实时订阅帧（`dshd.host.mux.subscribe` / `unsubscribe` / `frame`）

#### 订阅与取消订阅（Client -> Server）
```json
{ "type": "dshd.host.mux.subscribe", "requestId": "mux_1", "spaceId": "spc_personal_01" }
{ "type": "dshd.host.mux.unsubscribe", "requestId": "mux_1", "spaceId": "spc_personal_01" }
```
订阅确认使用 `dshd.host.rpc.response`（`{ requestId: "mux_1", ok: true, value: { subscribed: true } }`）。

#### 实时事件推送帧（Server -> Client）
```json
{
  "type": "dshd.host.mux.frame",
  "payload": {
    "rpcId": "cloud::spc_personal_01::42",
    "envelope": {
      "type": "server-request",
      "rpcId": "cloud::spc_personal_01::42",
      "payload": {
        "type": "approval/requested",
        "sessionId": "ses_01J...",
        "approvalId": "apr_01J...",
        "toolName": "subprocess.exec",
        "reason": "Run npm test in sandbox"
      }
    }
  }
}
```

- **聚合三大逻辑流**：`$events`（`host/session-added|removed|status`, `host/agent-error`）、`session/control`（`session/projection`, `session/queue`, `session/jobs`）、`workspace/follow`（`host/workspace-changed|removed|order-changed`, `host/archived-sessions-changed`）。
- **审批重放与广播解决**：客户端新连上并订阅 Mux 时，服务端必须立即重放当前 Space 所有 `pending` 状态的 `approval/requested`；任一端通过 `respond` 或 IM `Needs You` 裁决后，向所有活跃 Mux 订阅者广播 `approval/resolved`。
- **块流过滤**：Mux 同样过滤 `assistant/chunk`，正文更新通过 `assistant/message` 与客户端增量拉取结合实现。

---

## 3. 混合路由与背压保护

1. **只读角色拦截**：`viewer` 发起任何写操作 RPC（`session.prompt`, `session.create`, `git-commit`, `respond` 等）时，网关直接返回 `ok: false`（`RBAC_SPACE_ACCESS_DENIED`），不进入下游执行器。
2. **连接限额与背压**：单用户同时允许最多 8 条活跃 `/mobile/v2/ws` 连接；单连接未消费发送缓冲上限 4 MiB，超时慢消费者主动断开（close `4008 SLOW_CONSUMER`）避免拖垮网关进程。
3. **身份透传与上游桥接**：网关转发到云端 Space Runner 上游（`/api/host/rpc`、`/api/git/rpc`、`ws://.../api/remote.mux`）或设备隧道时，固定注入经 JWT 验签得到的 `actorUserId` 与解析出的 `executionOwnerId`，防止越权冒充；当该 JWT 所属会话 `sid` 被登出吊销时，服务端实时断开活跃连接（`4001 SESSION_REVOKED`）并拒绝后续全部帧。
4. **订阅/配额驱逐关闭码**：当云端 Space 在运行期间触发订阅失效、余额/配额耗尽或方案限制驱逐（`onRuntimeEvicted`）时，网关主动撤销该 Space 的活跃 Mux 订阅并关闭关联 WebSocket 连接：
   - `4402`：订阅权益不足或计费配额/余额耗尽（close reason：`SUBSCRIPTION_REQUIRED` 或 `QUOTA_EXCEEDED`）；
   - `4403`：超出当前订阅方案限制（如并发沙箱或方案规格限制，close reason：`PLAN_LIMIT_EXCEEDED`）；
   - `4503`：其他运行时驱逐或不可用错误（close reason：`RUNTIME_EVICTED`、`RUNTIME_UNAVAILABLE` 或具体错误码；非订阅/配额类的运行时检查异常默认归入 `RUNTIME_UNAVAILABLE` / `4503`）。

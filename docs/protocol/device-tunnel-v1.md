# Wisle-Cloud 设备隧道协议规范（v1）

- **状态**：已冻结（Frozen v1）
- **定位**：Wisle 桌面端 / 本机执行器与 `Wisle-Cloud` 之间出站 WebSocket 隧道、六态生命周期、版本门禁、三级入站安全门禁及 Capy 式本地编译运行原语的**单一真相源**。

---

## 1. 架构与安全前提

1. **出站连接模型**：桌面端或独立本地执行器作为客户端，**主动出站**连接至云端 `WSS /api/v1/devices/tunnel`。本机不监听任何公网端口，也不暴露未鉴权反向代理。
2. **双凭据物理隔离（桌面端合同）**：
   - 用户登录会话存储在 `cloud-session.json`（DPAPI 加密，登出即删除）。
   - 设备持久凭据存储在 `cloud-devices.json`（按 `(serverOrigin, spaceId)` 隔离并以 DPAPI 加密，保存 `{ userId, serverId, deviceId, deviceSecret }`；登出仅断开隧道标为 `signed_out`，不删设备凭据）。
3. **本机信任封条与 Fail-closed**：
   - 桌面端主进程维护 `device-trust.json`（`mode: "off" | "observe" | "enforce"` 与目录授信链）及伴生 DPAPI 加密封条 `device-trust.json.seal`（保存 `{ mode, digest: sha256_base64url(JSON) }`）。
   - 若启动或读取时 `.seal` 缺失、解密失败、摘要不一致或 `mode` 冲突，本机立即丢弃篡改配置并回退到 `enforce` 模式，同时拒绝放行非白名单远端指令。

---

## 2. 设备登记、吊销与六态状态机

### 2.1 设备生命周期接口

- **`POST /api/v1/devices/register`**（需用户 Bearer JWT）
  - 请求：
    ```json
    {
      "deviceId": "dev_optional_stable_uuid",
      "spaceId": "spc_...",
      "name": "Alice-Windows-Workstation",
      "platform": "win32",
      "arch": "x64",
      "clientVersion": "0.4.0",
      "protocolVersion": "1.0",
      "capabilities": ["worktree", "handoff", "dev_loop", "ports", "fs", "subprocess"]
    }
    ```
  - 校验：校验 `clientVersion >= serverInfo.minClientVersion` 与 `protocolVersion === "1.0"`；若 `deviceId` 曾被吊销（存在 tombstone 记录），直接拒绝并返回 `403 DEVICE_REVOKED`。
  - 响应：`201 Created`，返回 `{ deviceId, spaceId, ownerUserId, serverId, deviceSecret, status: "paired_offline", createdAtMs }`。
  - **服务端存储约束**：服务端仅存储 `sha256(deviceSecret)` 摘要（加服务器椒盐或直接强随机 256-bit 密钥 SHA-256 哈希），不在数据库明文保存 `deviceSecret`。

- **`GET /api/v1/devices`**（需用户 Bearer JWT）
  - 列出当前用户/Space 的全部设备及实时在线状态（`online_idle` / `busy` / `paired_offline` / `revoked`）。已吊销设备保留 tombstone 摘要展示或标记 `revokedAtMs`。

- **`DELETE /api/v1/devices/:deviceId`**（或 **`POST /api/v1/devices/:deviceId/revoke`**）
  - 服务端立即写入 `revokedAtMs` 与 `tombstoneReason`（**Tombstone 墓碑不可逆**）。
  - 若设备当前存在活跃 WSS 连接，服务端立即向隧道发送关闭帧 `4003 DEVICE_REVOKED` 并强制断开 socket。
  - 任何后续使用该 `deviceId` 或旧 `deviceSecret` 的隧道连接与 RPC 派发一律永久返回 `DEVICE_REVOKED`。

- **`POST /api/v1/devices/:deviceId/rpc`** / **`GET /api/v1/devices/:deviceId/rpc/active`** / **`POST /api/v1/devices/:deviceId/rpc/:rpcId/cancel`**
  - 通过出站 WSS 隧道向在线设备派发、观测或取消在途原语调用。

### 2.2 Capy 式设备六态（Device States）

Wisle 端云统一维护设备六态模型（兼顾服务端隧道视角与桌面本地状态）：

| 状态 | 归属视角 | 触发条件与含义 | 是否可接收 RPC |
| --- | --- | --- | --- |
| `unpaired` | 本地 / 尚未登记 | 本地 `cloud-devices.json` 无对应 `(serverOrigin, spaceId)` 记录 | 否 |
| `signed_out` | 本地暂停 | 用户已登出 `cloud-session.json`，本地保留 `cloud-devices.json` 凭据但主动停止连接；同号重登自动恢复 | 否 |
| `foreign` | 本地跨号保护 | 本地设备凭据归属 `userA`，但当前登录账号为 `userB`；须用户确认清理旧归属并触发吊销后才可重配 | 否 |
| `paired_offline` (`offline`) | 服务端 / 本地 | 已登记且未吊销，但当前无活跃出站 WSS 隧道（或心跳超时） | 否（`DEVICE_OFFLINE`） |
| `online_idle` (`online`) | 服务端 / 本地 | 出站 WSS 已握手通过版本门禁且心跳健康，空闲待命 | 是 |
| `busy` | 服务端 / 本地 | 正在执行活动 RPC / Handoff / `dev_loop` 任务（仍可接收取消或只读探针） | 按并发配额 |
| `revoked` | 服务端 Tombstone + 本地 | 服务端已吊销写入墓碑，或用户主动移除本地设备授权；永不自动复活 | 永久禁止（`DEVICE_REVOKED`） |

*(注：桌面本地静态配对槽位六态为 `unpaired | signed_out | foreign | online | offline | revoked`，在线进一步细分为 `online_idle` 与 `busy`。)*

### 2.3 版本门禁（Version Gate）

在设备登记及每次 WSS 握手时，服务端必须执行版本门禁检查：
- 比较 `clientVersion`（SemVer）与服务端配置 `MIN_DEVICE_CLIENT_VERSION`（默认 `"0.4.0"`）；
- 检查 `protocolVersion === "1.0"`；
- 不满足条件时：
  - HTTP 注册接口返回 `426 Upgrade Required`（`DEVICE_VERSION_TOO_OLD`）；
  - WSS 隧道握手立即下发 `device.hello_error` 并以 close code `4009` 断开连接，附带 `{ code: "DEVICE_VERSION_TOO_OLD", minClientVersion, currentClientVersion }`。

---

## 3. 出站 WSS 帧协议（`WSS /api/v1/devices/tunnel`）

### 3.1 建连认证与握手

连接地址：`wss://<server-origin>/api/v1/devices/tunnel`

握手请求头（亦可在建连后 5 秒首帧 `device.hello` 提交，二选一或同时提交以兼容不同客户端库）：
```http
X-Wisle-Device-Id: dev_...
Authorization: Device <deviceSecret>
X-Wisle-Client-Version: 0.4.0
X-Wisle-Protocol-Version: 1.0
```

握手流程：
1. 客户端连上后发送 `device.hello`（包含 `deviceId`, `deviceSecret`（若未放 Header）, `clientVersion`, `protocolVersion`, `trustMode`, `sealIntact`, `capabilities`, `workspaces`）。
2. 服务端校验：
   - 设备是否存在 -> 否：close `4004 DEVICE_NOT_FOUND`
   - 是否已吊销 tombstone -> 是：close `4003 DEVICE_REVOKED`
   - `sha256(deviceSecret)` 是否匹配 -> 否：close `4001 UNAUTHORIZED`
   - 版本门禁 `clientVersion >= minClientVersion` -> 否：close `4009 DEVICE_VERSION_TOO_OLD`
3. 校验通过后服务端踢掉同 `deviceId` 的旧僵尸连接（close `4008 SESSION_REPLACED`），注册新连接为在线状态并回发 `device.hello_ack`。

### 3.2 帧格式定义

所有帧均为 UTF-8 JSON 对象（大体积文件分块流可经 Base64 分片或复用二进制分块帧头）。

#### (1) `device.hello`（Device -> Cloud）
```json
{
  "type": "device.hello",
  "deviceId": "dev_01J...",
  "deviceSecret": "dsec_...",
  "clientVersion": "0.4.0",
  "protocolVersion": "1.0",
  "trustMode": "enforce",
  "sealIntact": true,
  "capabilities": ["worktree", "handoff", "dev_loop", "ports", "fs", "subprocess"]
}
```

#### (2) `device.hello_ack`（Cloud -> Device）
```json
{
  "type": "device.hello_ack",
  "deviceId": "dev_01J...",
  "spaceId": "spc_01J...",
  "serverId": "srv_...",
  "heartbeatIntervalMs": 30000,
  "heartbeatTimeoutMs": 90000,
  "serverTimeMs": 1796100000000
}
```

#### (3) `device.ping` / `device.pong`（双向保活）
```json
{ "type": "device.ping", "seq": 12, "tsMs": 1796100000000 }
{ "type": "device.pong", "seq": 12, "tsMs": 1796100000001, "activeJobs": 1 }
```

#### (4) `device.trust_state`（Device -> Cloud）
当本机 `.seal` 状态变化或用户通过系统原生确认框切换保护模式时主动上报：
```json
{
  "type": "device.trust_state",
  "trustMode": "enforce",
  "sealIntact": true,
  "tamperDetected": false,
  "activeStandingGrantIds": ["sg_01J..."]
}
```

#### (5) `rpc.request`（Cloud -> Device）
`standingGrantId`（可选）填写**云端** `standing-grant` 编号（对应桌面本机记录的 `remoteGrantId`）。云端在向设备派发带 `standingGrantId` 的请求前，会复核该授权是否有效、未撤销、未过期、绑定了目标设备且工具/级别/范围匹配，任一条件不满足则返回 `403 DEVICE_TRUST_DENIED` 而不下发给设备。
```json
{
  "type": "rpc.request",
  "rpcId": "rpc_01J...",
  "spaceId": "spc_01J...",
  "sessionId": "ses_01J...",
  "actorUserId": "usr_alice",
  "executionOwnerId": "usr_alice",
  "permissionTier": "run",
  "method": "worktree_ensure",
  "params": {
    "repoKey": "github.com/acme/wisle",
    "branch": "feat/cloud-sync",
    "baseRef": "origin/main"
  },
  "timeoutMs": 30000,
  "standingGrantId": null
}
```

#### (6) `rpc.stream`（Device -> Cloud，流式日志/PTY/输出）
```json
{
  "type": "rpc.stream",
  "rpcId": "rpc_01J...",
  "seq": 1,
  "channel": "stdout",
  "data": "Building project...\n"
}
```

#### (7) `rpc.response`（Device -> Cloud）
```json
{
  "type": "rpc.response",
  "rpcId": "rpc_01J...",
  "ok": true,
  "result": { ... }
}
```

#### (8) `rpc.cancel`（Cloud -> Device，超时或主动取消）
```json
{
  "type": "rpc.cancel",
  "rpcId": "rpc_01J...",
  "reason": "TIMEOUT"
}
```
错误响应：
```json
{
  "type": "rpc.response",
  "rpcId": "rpc_01J...",
  "ok": false,
  "error": {
    "code": "DEVICE_TRUST_DENIED",
    "message": "Operation denied by enforce mode without user confirmation"
  }
}
```

#### (9) `standing_grant.revoked`（Cloud -> Device，免审批授权撤销通知）
当云端首次撤销某条 `standing-grant` 时下发（`grantId` 为云端编号，对应桌面端 `remoteGrantId`）：若授权绑定了 `deviceId`，仅发给该空间内对应的在线设备；若 `deviceId` 为 `null`，则发给该空间内全部在线设备。
```json
{
  "type": "standing_grant.revoked",
  "spaceId": "spc_01J...",
  "grantId": "sg_01J...",
  "deviceId": "dev_01J...",
  "revokedAtMs": 1796101234567
}
```

---

## 4. 三级入站安全门禁

桌面端主进程依据 `permissionTier` 与本地 `device-trust.json(.seal)` 实施强制门禁；云端在派发 `rpc.request` 前同步校验并拒绝未知方法。

| 级别 | 定位 | 涵盖方法白名单 | `enforce` 模式行为 |
| --- | --- | --- | --- |
| `read-only` | 免弹窗只读浏览白名单 | `drive_status`, `folder_browse`, `fs.stat`, `fs.list`, `fs.read`, `git.status`, `git.diff`, `git.log`, `git.branch_list`, `worktree_list`, `handoff_probe`, `dev_loop_status`, `ports.list` | 工作区白名单内直接放行（禁止越界读取 `~/.ssh`、`~/.aws` 等敏感路径） |
| `run` | 文件写改、命令、Git 写与编译运行 | `fs.write`, `fs.delete`, `subprocess.exec`, `subprocess.kill`, `pty.*`, `worktree_ensure`, `worktree_archive`, `worktree_restore`, `worktree_delete`, `handoff_capture`, `handoff_restore`, `handoff_release`, `dev_loop_start`, `dev_loop_stop`, `ports.forward`, `ports.close`, `git.commit`, `git.checkout`, `git.stage_patch` | 须本机用户单次确认或命中有效 `standing-grant`（含原生确认签发Attestation）；未授权拒绝返回 `DEVICE_TRUST_DENIED` |
| `computer-use` | 桌面截图、录屏、键鼠操控 | `screen.capture`, `screen.record`, `input.mouse`, `input.keyboard`, `window.focus` | **每次或显式高危会话级原生确认**；严禁通过 `standing-grant` 无限制放行 |

**降级与免密红线**：
- 将本地保护模式从 `enforce` 降级为 `observe` 或 `off`，或者为常驻 Bot 签发最长 30 天 `standing-grant`，**必须**由桌面主进程调用系统原生 `dialog.showMessageBox`（默认焦点在「取消」按钮），不可由云端或渲染页静默完成。

---

## 5. Capy 式本地编译运行原语规范

### 5.1 Worktree 管理原语

| 方法 | Tier | 请求参数 | 返回结果 |
| --- | --- | --- | --- |
| `worktree_ensure` | `run` | `{ repoKey, branch, baseRef?, pathHint? }` | `{ worktreeId, worktreePath, branch, headSha, created: boolean }` |
| `worktree_list` | `read-only` | `{ repoKey? }` | `{ items: [{ worktreeId, repoKey, worktreePath, branch, headSha, archived, dirty }] }` |
| `worktree_archive` | `run` | `{ worktreeId, force?: boolean }` | `{ worktreeId, archivedAtMs }` |
| `worktree_restore` | `run` | `{ worktreeId }` | `{ worktreeId, worktreePath, headSha }` |
| `worktree_delete` | `run` | `{ worktreeId, deleteBranch?: boolean }` | `{ worktreeId, deleted: true }` |

### 5.2 Handoff 无损移交原语（云沙箱 ⇄ 本机 Worktree）

| 方法 | Tier | 请求参数 | 返回结果 |
| --- | --- | --- | --- |
| `handoff_capture` | `run` | `{ worktreeId?, cwd?, baseSha?, includeUntracked?: boolean, maxBytes?: number }` | `{ handoffId, baseSha, bundleSha256, patchBase64?, patchUrl?, patchBytes, untrackedCount, filesChanged }` |
| `handoff_probe` | `read-only` | `{ worktreeId?, cwd?, baseSha, files?: string[] }` | `{ canCleanApply: boolean, currentHeadSha, dirtyFiles: string[], conflictingFiles: string[] }` |
| `handoff_restore` | `run` | `{ handoffId, targetWorktreeId, strategy: "patch-and-untracked" | "checkout-overlay", stashBeforeApply?: boolean }` | `{ applied: true, headSha, backupRef? }` |
| `handoff_release` | `run` | `{ handoffId }` | `{ handoffId, released: true }` |

### 5.3 Dev Loop 与端口原语

| 方法 | Tier | 请求参数 | 返回结果 |
| --- | --- | --- | --- |
| `dev_loop_start` | `run` | `{ worktreeId, command, args?: string[], cwd?, envWhitelist?: Record<string, string>, readyPattern?, healthUrl? }` | `{ loopId, pid, status: "starting" | "running", ports: number[] }` |
| `dev_loop_stop` | `run` | `{ loopId, signal?: "SIGTERM" | "SIGKILL" }` | `{ loopId, stopped: true, exitCode }` |
| `dev_loop_status` | `read-only` | `{ loopId? }` | `{ loops: [{ loopId, worktreeId, status, pid, ports, uptimeMs, lastOutputTail }] }` |
| `ports.list` | `read-only` | `{ pid?, worktreeId? }` | `{ ports: [{ port, protocol: "tcp", host: "127.0.0.1", pid, processName? }] }` |
| `ports.forward` | `run` | `{ localPort, bindScope: "loopback" | "space_tunnel", ttlSec? }` | `{ forwardId, localPort, tunnelUrl }` |
| `ports.close` | `run` | `{ forwardId }` | `{ closed: true }` |

### 5.4 文件系统与子进程原语

| 方法 | Tier | 请求参数 | 返回结果 |
| --- | --- | --- | --- |
| `drive_status` | `read-only` | `{}` | `{ drives: [{ root, label, freeBytes, totalBytes }] }` |
| `folder_browse` | `read-only` | `{ path?, limit? }` | `{ currentPath, parentPath?, entries: [{ name, path, kind: "dir" | "file" }] }` |
| `fs.stat` | `read-only` | `{ worktreeId?, path }` | `{ exists, kind, sizeBytes, mtimeMs }` |
| `fs.list` | `read-only` | `{ worktreeId?, path, depth?: number }` | `{ entries: [{ path, kind, sizeBytes }] }` |
| `fs.read` | `read-only` | `{ worktreeId?, path, offset?: number, maxBytes?: number }` | `{ encoding: "utf8" | "base64", content, eof: boolean, sizeBytes }` |
| `fs.write` | `run` | `{ worktreeId?, path, content, encoding?: "utf8" | "base64", createParents?: boolean }` | `{ bytesWritten, sha256 }` |
| `fs.delete` | `run` | `{ worktreeId?, path, recursive?: boolean }` | `{ deleted: true }` |
| `subprocess.exec` | `run` | `{ worktreeId?, cwd?, command, args?: string[], envWhitelist?: Record<string, string>, timeoutMs?: number }` | `{ exitCode, stdout, stderr, durationMs, timedOut: boolean }` |
| `subprocess.kill` | `run` | `{ pid, signal?: "SIGTERM" | "SIGKILL" }` | `{ killed: boolean }` |

- **路径安全边界**：除显式用于初始目录选择的 `drive_status` / `folder_browse` 外，`fs.*` 与 `subprocess.exec` 必须受本机 `workspace-authority` 约束，解析真实规范化路径（`realpath`）验证位于已授信工作区或 Worktree 内，绝不允许 `..` 或 symlink/junction 逃逸。

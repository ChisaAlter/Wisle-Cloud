# Wisle-Cloud 云端交互审批与 Standing-Grant 协议规范（v1）

- **状态**：已冻结（Frozen v1）
- **定位**：云端无人值守 Agent / 常驻 Bot 的 `ConfirmationProvider`、`Needs You` 多端/IM 交互审批闭环，以及 30 天内受限 `standing-grant` 白名单机制的**单一真相源**。

---

## 1. 安全底线（Fail-Closed）

1. **缺省关闭（Fail-Closed）**：当无可用审批者在线、审批超时、回调验签失败或本机信任封条 `device-trust.json.seal` 校验失败时，所有受控请求一律裁决为 `unavailable` 或 `rejected`，**绝对禁止超时自动放行**。
2. **职责归因**：所有审批请求与审批决策均记录 `actor_user_id`（批准人）与 `execution_owner_id`（执行归属主体）。
3. **一次有效与防重放**：单次审批结果仅对应当前 `approvalId`（`allowed-once`）；扩大免弹窗范围必须显式走受限 `standing-grant` 协议。

---

## 2. 云端 `ConfirmationProvider` 契约

云端 Harness 运行时（Space Runner / Cloud Sandbox）实现统一的 `ConfirmationProvider`，与核心 `ApprovalService` 语义保持严格对齐：

### 2.1 状态与结果枚举

- **请求状态**：`pending` -> `allowed-once` | `rejected` | `cancelled` | `unavailable` | `snoozed`（仅 `Needs You` 卡片支持延迟提醒）
- **核心动作类型（`kind`）**：
  - `tool_approval`：工具执行拦截（如 `run` / `computer-use` / 外部写操作）
  - `needs_you_ask`：Bot 暂停任务向主人发起选择题或确认（对应 `Needs You` 卡片）
  - `plan_approval`：执行计划审批

### 2.2 审批请求数据结构（`CloudConfirmationRequest`）

```json
{
  "approvalId": "apr_01J...",
  "spaceId": "spc_01J...",
  "sessionId": "ses_01J...",
  "botId": "bot_release_captain",
  "kind": "tool_approval",
  "permissionTier": "run",
  "toolName": "subprocess.exec",
  "callId": "call_abc123",
  "targetDeviceId": "dev_win_01",
  "actorUserId": "usr_alice",
  "executionOwnerId": "usr_alice",
  "title": "在本机工作区运行构建与测试",
  "reason": "Need to verify Windows build before creating PR",
  "targetSummary": {
    "command": "npm test",
    "logicalRepoKey": "github.com/wisle-ai/wisle-cloud",
    "path": "."
  },
  "askOptions": null,
  "status": "pending",
  "createdAtMs": 1796100000000,
  "expiresAtMs": 1796100900000
}
```

### 2.3 多端并发裁决（原子 Claim 语义）

同一条 `pending` 审批可同时扇出到桌面主窗口、Web、`WSS /mobile/v2/ws`（`dshd.host.mux.frame`）以及已绑定的 IM 渠道（飞书/Telegram/微信等）。服务端在数据库层以原子事务更新：

```sql
UPDATE confirmation_requests
SET status = :nextStatus,
    decided_by_user_id = :actorUserId,
    decided_via = :channel,
    decided_at_ms = :now
WHERE id = :approvalId AND status = 'pending' AND expires_at_ms > :now;
```

过期收敛：在列出待处理审批或处理审批之前，服务端先将 `status = 'pending' AND expires_at_ms <= :now` 的记录原子更新为 `unavailable`（`decided_via = 'expired'`、`decided_by_user_id = NULL`），并仅对状态真正发生变更的记录触发一次 `approval/resolved`（`outcome = 'unavailable'`）广播，以便各端自动清除已过期弹窗。

返回三态之一（对齐 `ApprovalClaimResult`）：
- `{ "status": "accepted", "outcome": "allowed-once" }`：首个有效应答者抢占成功，唤醒挂起的云端 Agent 并向其他所有端广播 `approval/resolved`（清除弹窗/更新 IM 卡片为已处理）。
- `{ "status": "already-resolved", "outcome": "allowed-once" }`：慢一步的其他端收到此结果并提示“已由其他端处理”。
- `{ "status": "not-pending" }`：已取消（`cancelled`）、已过期/不可用（`unavailable`）或请求不存在。

---

## 3. `Needs You` 多端与 IM 交互审批契约

### 3.1 REST API（桌面端 / Web / 管理端）

- **`GET /api/v1/spaces/:spaceId/confirmations/pending`**
  - 列出当前 Space 内所有待处理审批与 `Needs You` 条目（含剩余过期时间）。
- **`POST /api/v1/spaces/:spaceId/confirmations/:approvalId/respond`**
  - 请求体：
    ```json
    {
      "decision": "allowed-once",
      "selectedOptionId": null,
      "comment": "Approved for release verification",
      "snoozeMinutes": null
    }
    ```
  - `decision` 枚举：`"allowed-once"` | `"rejected"` | `"snooze"`（当 `kind === "needs_you_ask"` 或 `"plan_approval"` 时允许 `"snooze"`）。
  - 权限检查：仅允许该 Space 的 `owner`、`admin` 或指定负责的 `actorUserId` 进行裁决；`viewer` 一律拒绝（`403 RBAC_SPACE_ACCESS_DENIED`）。

### 3.2 IM 出站卡片与回调签名校验

当 Space 配置了 IM 渠道（`dsh-im` 上云网关，如飞书 Schema 2.0 互动卡片 / Telegram Inline Keyboard）时：

1. **卡片生成**：
   - 云端为每个动作按钮生成防篡改 `actionToken`（HMAC-SHA256 签名 `{ approvalId, spaceId, action, allowedOperatorIds, exp }`）。
   - 飞书 Schema 2.0 卡片展示：标题、来源 Bot 名称、目标摘要（命令/路径/设备名）、风险等级标签及「批准」「拒绝」「稍后提醒 (Snooze 30m)」按钮。
2. **回调鉴权（Single-Owner Access Gate）**：
   - **`POST /api/v1/im/callbacks/:channel/needs-you`**
   - 校验 IM 渠道平台签名 + `actionToken` 签名与有效期。
   - **单人责任制门禁**：核验回调携带的平台操作者 `operatorId` 必须映射并匹配该 Space 允许审批的 `owner` / `actorUserId`（群聊中其他非授权成员点击按钮一律拒绝并回传提示“无权操作此审批”）。
   - 核验通过后调用同一原子 Claim 状态机完成裁决，并同步更新 IM 原卡片状态与桌面/移动端 Mux 流。

---

## 4. `standing-grant` 白名单契约

用于允许云端常驻 Bot 或自动化流程在明确受限的边界内免逐次弹窗运行（例如“允许 Release Captain 在 14 天内对本仓库只读与运行 `npm test`”）。

### 4.1 强制约束

1. **硬性有效期上限**：`expiresAtMs - createdAtMs <= 30 * 24 * 3600 * 1000`（**最长 30 天**）。服务端拒绝任何超过 30 天或永久有效的签发请求，且到期不自动续期。
2. **禁止通配符提权**：
   - `allowedTier` 仅允许 `"read-only"` 或 `"run"`；**严禁**签发覆盖 `"computer-use"` 的 `standing-grant`。
   - 至少必须显式锁定 `spaceId`、`botId`（或 `agentPreset`）、`toolAllowlist`（非空精确工具名数组，首尾无空格且不含 `*`、`?`、`[`、`]`）；若为带 `deviceId` 的设备授权，工具名还必须已在设备隧道方法白名单中登记且级别不高于 `allowedTier`（沙箱授权如 `bash`、`read_file` 不受设备方法表限制）。
   - 若涉及 `run` 级别授权，必须指定至少一个非空的 `logicalRepoKey`、`pathPrefixes` 或 `commandPrefixes`；若包含 `subprocess.exec` 或 `dev_loop_start`，则 `commandPrefixes` 必须非空。
   - `pathPrefixes` 不允许空串、`*` 或 `..` 段（`.` 表示整个工作区相对路径；沙箱授权允许绝对路径）；`commandPrefixes` 不允许空串、`*` 或命令连接字符（``/[;|&`$\r\n<>]/``）。
3. **本机设备隧道归属与双签铁律（Local Native Attestation）**：
   - 若 `standing-grant` 包含 `deviceId`（无论 `read-only` 还是 `run`），服务端都会核对 `devices` 表：设备必须存在且属于当前空间（否则返回 `404 DEVICE_NOT_FOUND`），且未撤销、`sealIntact === true`、`ownerUserId === actorUserId`（否则返回 `403 DEVICE_TRUST_DENIED`）。
   - 对于带 `deviceId` 的 `run` 级授权：
     - 桌面端主进程必须在本地弹出系统原生 **`dialog.showMessageBox`（默认焦点在「取消」）**。
     - 用户确认后，桌面端将证明对象以 JSON 字符串提交到服务端 `localAttestation` 字段，服务端校验以下字段（允许包含其他扩展字段）：
       - `scheme`：必须为 `"wisle-seal-attestation-v1"`；
       - `trustMode`：必须为 `"enforce"`、`"observe"` 或 `"off"`；
       - `nonce`：匹配 `/^[A-Za-z0-9_-]{16,128}$/`；
       - `issuedAtMs`：正整数时间戳，与服务端时间相差不超过 24 小时（含边界，兼容确认框停留与时钟偏差）；
       - `digest`：43 位 base64url 字符串（解码后 32 字节）。
     - **云端严禁在缺少有效本机 `localAttestation` 的情况下为设备隧道激活 `run` 级 `standing-grant`**。

### 4.2 Standing Grant 数据结构与接口

> 说明：带 `commandPrefixes` 的授权仅匹配携带命令参数的调用（如 `subprocess.exec`、`dev_loop_start`），不适用于不携带命令的文件或工作树操作，因此命令与文件/工作树操作应分别签发。

```json
{
  "grantId": "sg_01J...",
  "spaceId": "spc_01J...",
  "issuedByUserId": "usr_alice",
  "botId": "bot_ci_watcher",
  "deviceId": "dev_win_01",
  "logicalRepoKey": "github.com/wisle-ai/wisle-cloud",
  "allowedTier": "run",
  "toolAllowlist": ["subprocess.exec"],
  "pathPrefixes": ["."],
  "commandPrefixes": ["npm test", "npm run build"],
  "createdAtMs": 1796100000000,
  "expiresAtMs": 1798692000000,
  "revokedAtMs": null
}
```

- **编号关系**：云端签发的 `grantId` 与桌面本机生成的 `grantId` 为两个独立编号（均以 `sg_` 为前缀）；云端 REST 接口、设备 RPC 的 `standingGrantId` 以及撤销通知中的 `grantId` 一律使用**云端编号**（对应桌面本机记录中的 `remoteGrantId`）。
- **`POST /api/v1/spaces/:spaceId/standing-grants`**：签发白名单（校验 30 天上限、禁止 `computer-use`、范围约束、设备归属与 `localAttestation`）。
- **`GET /api/v1/spaces/:spaceId/standing-grants`**：列出当前有效与已过期的白名单。
- **`DELETE /api/v1/spaces/:spaceId/standing-grants/:grantId`**：立即吊销并返回真实状态：
  - 首次撤销：返回 `200 { "revoked": true }`，并向在线设备隧道下发 `standing_grant.revoked` 通知帧（绑定设备仅发给该空间内的对应设备，未绑定设备则发给该空间内全部在线设备）；
  - 重复撤销已吊销记录：返回 `200 { "revoked": false, "alreadyRevoked": true }`，不修改原撤销时间，也不重复发送通知；
  - 本空间不存在该授权：返回 `404 VALIDATION_ERROR`。
  - 隧道通知帧格式：
    ```json
    {
      "type": "standing_grant.revoked",
      "spaceId": "spc_01J...",
      "grantId": "sg_01J...",
      "deviceId": "dev_win_01",
      "revokedAtMs": 1796101234567
    }
    ```
- **匹配审计**：每次命中 `standing-grant` 自动放行时，必须在会话日志写入含 `standingGrantId` 的 `approval/asked` 与 `approval/decided` 审计记录，保证事后可追溯。

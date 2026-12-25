# Wisle-Cloud REST API 协议规范（v1）

- **状态**：已冻结（Frozen v1）
- **定位**：Wisle 桌面端、自建服务端与官方云共用的 HTTP/REST 接口**单一真相源**。
- **协议前缀**：`/api/v1`
- **编码与时间**：请求与响应体均为 `application/json; charset=utf-8`（SSE 与流式导出除外）；所有时间戳统一采用 Unix 毫秒整数（`*AtMs`）或 RFC 3339 UTC 字符串（文档内各接口明确标注）。
- **自定义深链回调**：桌面主包注册 `wisle://auth/callback`（不污染 `Wisle Launcher`）；本地回环回调允许 `http://127.0.0.1:<port>/auth/callback`。

---

## 1. 通用响应信封与鉴权头

### 1.1 鉴权头

除 `/api/v1/server-info` 与认证握手端点外，所有受保护接口均需携带：

```http
Authorization: Bearer <wisle_access_jwt>
X-Wisle-Client-Version: 0.4.0
X-Wisle-Space-Id: <space_id>   # 可选；省略时默认取 JWT 中 activeSpaceId 或用户个人默认 Space
```

### 1.2 统一成功与错误信封

成功响应（2xx）：

```json
{
  "ok": true,
  "data": { ... },
  "requestId": "req_01J..."
}
```

失败响应（4xx / 5xx）：

```json
{
  "ok": false,
  "error": {
    "code": "AUTH_PKCE_INVALID",
    "message": "PKCE code_verifier verification failed",
    "retryable": false,
    "details": {},
    "requestId": "req_01J..."
  }
}
```

### 1.3 统一错误码表

| 错误码 | HTTP 状态 | `retryable` | 语义与处理约定 |
| --- | --- | --- | --- |
| `VALIDATION_ERROR` | `400`/`404`/`409` | `false` | 请求参数不合法（`400`）、校验目标不存在（`404`，如无效兑换码）或业务状态冲突（`409`，如重复兑换/高阶方案拒兑低阶码） |
| `AUTH_INVALID_CREDENTIALS` | `401` | `false` | 用户名/密码不匹配，或登录凭据无效 |
| `AUTH_PKCE_INVALID` | `400`/`401` | `false` | PKCE `code_challenge` 缺失、非 `S256`、`code` 过期/已核销或 `code_verifier` 校验失败 |
| `AUTH_TOKEN_EXPIRED` | `401` | `true` | 访问令牌过期，应走 `refresh_token` 轮换刷新或重新登录 |
| `AUTH_FORBIDDEN` | `403` | `false` | 当前身份无权访问目标资源或服务端未开启该认证方式 |
| `RBAC_SPACE_ACCESS_DENIED` | `403` | `false` | 当前 `actor_user_id` 非目标 Space 成员或角色权限不足 |
| `CREDENTIAL_NOT_FOUND` | `404` | `false` | 指定凭据连接不存在或已物理删除 |
| `CREDENTIAL_DECRYPT_FAILED` | `500` | `false` | 主密钥不匹配或密文 AuthTag 校验失败（Fail-closed，禁止降级返回） |
| `CREDENTIAL_LEASE_TIMEOUT` | `503` | `true` | 并发刷新租约锁等待超时，客户端可短暂退避重试 |
| `CREDENTIAL_REAUTH_REQUIRED` | `409` | `false` | 上游 OAuth 返回 `invalid_grant` 等不可恢复错误，需用户重新授权 |
| `MODEL_ROUTE_UNAVAILABLE` | `404` | `false` | 三级路由均无可用模型连接 |
| `MODEL_FALLBACK_BLOCKED` | `403` | `false` | 个人/Space 无可用连接且配置禁止回退至服务端默认额度 |
| `DEVICE_NOT_FOUND` | `404` | `false` | 设备 ID 未登记 |
| `DEVICE_REVOKED` | `403` | `false` | 设备已被吊销并写入 tombstone，永久禁止重连与复用 ID |
| `DEVICE_VERSION_TOO_OLD` | `426` | `false` | 客户端版本低于 `minClientVersion`，需升级后连接 |
| `DEVICE_OFFLINE` | `503` | `true` | 设备未建立出站 WSS 隧道或心跳超时 |
| `DEVICE_TRUST_DENIED` | `403` | `false` | 本机 `device-trust.json(.seal)` 门禁拒绝或未完成原生确认 |
| `RUNTIME_UNAVAILABLE` | `503` | `true` | Space 执行器或容器沙箱尚未就绪/启动失败 |
| `HANDOFF_NOT_FOUND` | `404` | `false` | Handoff 快照不存在或已过期释放 |
| `BUNDLE_NOT_FOUND` | `404` | `false` | Portable Session Bundle 或 CAS 附件不存在 |
| `QUOTA_EXCEEDED` | `402` | `false` | 账户余额不足、周期配额上限已满或计费账户已冻结 |
| `SUBSCRIPTION_REQUIRED` | `402` | `false` | 当前订阅方案（如 Free）不包含云端沙箱、Handoff 或 Bundle 同步权益，需升级至 Pro/Max |
| `PLAN_LIMIT_EXCEEDED` | `403` | `false` | 超出当前订阅方案的并发沙箱数、机器规格、Bundle 存储容量或凭据同步数量上限 |
| `GITHUB_APP_NOT_INSTALLED` | `412` | `false` | 目标仓库未安装或未授权 Wisle GitHub App |
| `RATE_LIMITED` | `429` | `true` | 触发限流或并发保护，需按 `Retry-After` 响应头（正整数秒）重试；`details` 包含 `retryAfterSec` 与 `scope`（覆盖账密登录/授权、注册、修改密码、`/api/v1/auth/oauth/token`、`/oidc/token`、管理员认证失败、`/api/v1/billing/redeem` 及密码哈希队列上限） |
| `INTERNAL_ERROR` | `500` | `true` | 未预期内部错误（绝不向响应体泄露密钥或堆栈） |

---

## 2. 实例发现：`GET /api/v1/server-info`

无须鉴权。桌面端与移动端在连接任意 `serverOrigin`（官方云或自建服务器）前必须首先拉取此端点以确认模式与能力边界。

**响应 `data`：**

```json
{
  "serverId": "srv_wisle_official_01",
  "serverMode": "official",
  "displayName": "Wisle Cloud",
  "protocolVersion": "1.0",
  "minClientVersion": "0.4.0",
  "authMethods": ["pkce", "github"],
  "oauth": {
    "authorizationEndpoint": "/auth/authorize",
    "apiAuthorizationEndpoint": "/api/v1/auth/oauth/authorize",
    "tokenEndpoint": "/api/v1/auth/oauth/token",
    "codeChallengeMethodsSupported": ["S256"],
    "redirectUriAllowlist": [
      "wisle://auth/callback",
      "http://127.0.0.1:<port>/auth/callback",
      "<requestOrigin>/login"
    ]
  },
  "capabilities": {
    "credentialsVault": true,
    "deviceTunnel": true,
    "mobileGateway": true,
    "cloudSandbox": true,
    "githubApp": true,
    "portableBundle": true
  },
  "defaultModels": [
    {
      "provider": "deepseek",
      "model": "deepseek-chat",
      "reasoning": false
    },
    {
      "provider": "deepseek",
      "model": "deepseek-reasoner",
      "reasoning": true
    }
  ]
}
```

- `serverMode`：`official` | `self-hosted`。
- 自建服默认开启 `authMethods: ["password", "pkce"]`（配置 GitHub OAuth 后追加 `"github"`）；官方云默认禁用 `"password"`。

---

## 3. 认证与令牌（OAuth2 PKCE + 自建服账密 / GitHub）

### 3.1 自建服账密注册与登录

仅当 `serverInfo.authMethods` 包含 `"password"` 时开放；否则返回 `403 AUTH_FORBIDDEN`。

- **`POST /api/v1/auth/register`**
  - 请求：`{ "username": "alice", "email": "alice@example.com", "password": "strong-password-min-8", "displayName": "Alice" }`
  - 服务端行为：密码必须使用 `crypto.scrypt`（独立 16 字节随机盐 + `N=16384, r=8, p=1`）派生存储，严禁明文或无盐哈希；同时自动为该用户创建唯一个人默认 `Space`（`kind: "personal"`, `ownerUserId: user.id`）。
  - 响应：`201 Created`，返回 `{ user, defaultSpace, tokens: { accessToken, refreshToken, tokenType: "Bearer", expiresInSec } }`。
- **`POST /api/v1/auth/login`**
  - 请求：`{ "usernameOrEmail": "alice", "password": "..." }`
  - 使用恒定时间比较 `crypto.timingSafeEqual` 验证密码摘要。
  - 响应：`200 OK`，返回 `{ user, defaultSpace, tokens }`。

### 3.2 OAuth2 Authorization Code + PKCE (`S256`)

桌面端与原生移动端统一使用系统浏览器或授权页完成 PKCE 登录，**强制要求 `code_challenge_method = "S256"`**，拒绝 `plain` 或空挑战。

- **`GET /auth/authorize`** & **`POST /auth/authorize`**（自建服内置浏览器授权页）
  - `GET` 校验 `client_id`、`redirect_uri`（严格白名单：`wisle://auth/callback`、`http://127.0.0.1:<port>/auth/callback` 或同源 `<requestOrigin>/login`（不含 query/hash/userinfo））、`code_challenge`、`code_challenge_method=S256`、`state` 后渲染防点击劫持表单页（`X-Frame-Options: DENY`）。
  - `POST` 支持表单（`application/x-www-form-urlencoded`）与 JSON 提交账号密码或 Bearer 会话，校验后签发一次性 PKCE 授权码并 `302` 重定向至 `${redirect_uri}?code=...&state=...`（JSON 请求返回 `{ ok: true, data: issued }`）。

- **`POST /api/v1/auth/oauth/authorize`**（或浏览器表单确认后提交；自建服及测试亦支持认证会话直接签发授权码）
  - 参数：
    - `clientId`: 客户端标识（如 `"wisle-desktop"`, `"wisle-web"`, `"wisle-mobile-android"`, `"wisle-mobile-web"`）
    - `redirectUri`: 仅允许 `wisle://auth/callback`、`http://127.0.0.1:<port>/auth/callback` 或同源 `<requestOrigin>/login`（禁止开放重定向）
    - `codeChallenge`: `base64url(sha256(codeVerifier))`（43–128 位字符）
    - `codeChallengeMethod`: 必须为 `"S256"`
    - `state`: 客户端防 CSRF 随机串（原样回传）
    - `scope`: 默认 `"openid profile space:read space:write credentials:broker devices:tunnel"`
    - `userId` / 账密凭据（浏览器登录态 Cookie 或 Bearer 或测试显式身份上下文）
  - 响应：`{ "code": "ac_...", "state": "...", "redirectUrl": "wisle://auth/callback?code=ac_...&state=...", "expiresAtMs": 1796100000000 }`。
  - 授权码一次性有效，默认 TTL 300 秒，核销后立即标记 `consumedAtMs` 不可重放。

- **`POST /api/v1/auth/oauth/token`**
  - 模式 1（授权码换令牌）：
    ```json
    {
      "grantType": "authorization_code",
      "code": "ac_...",
      "redirectUri": "wisle://auth/callback",
      "clientId": "wisle-desktop",
      "codeVerifier": "<original-verifier-43-to-128-chars>"
    }
    ```
    服务端核验 `base64url(sha256(codeVerifier)) === storedCodeChallenge`、`redirectUri === storedRedirectUri`、`clientId === storedClientId`、`isAllowedRedirectUri(redirectUri, requestOrigin)` 且未过期/未消费。
  - 模式 2（轮换刷新令牌）：
    ```json
    {
      "grantType": "refresh_token",
      "refreshToken": "rt_..."
    }
    ```
    旧 `refreshToken` 立即作废并签发新 `refreshToken` + 新 `accessToken`；若检测到已轮换作废的旧 `refreshToken` 被重放，吊销整条会话族。
  - 响应：`{ "tokenType": "Bearer", "accessToken": "<jwt>", "refreshToken": "rt_...", "expiresInSec": 900, "user": { ... }, "defaultSpace": { ... } }`。

### 3.3 GitHub OAuth 登录

- **`GET /api/v1/auth/github/start`**
  - 参数：`redirectUri`、`codeChallenge`、`codeChallengeMethod=S256`、`state`。返回上游 GitHub OAuth 跳转 URL。
- **`POST /api/v1/auth/github/callback`**（或 `GET` 回调）
  - 验证 GitHub `code` 与 `state`，按 `githubUserId` 查找或创建用户及个人默认 `Space`，随后签发 Wisle PKCE 一次性 `code` 回跳 `redirectUri`。
- **`GET /api/v1/auth/external/:provider/start`** & **`GET /api/v1/auth/external/:provider/callback`**（支持桌面与官网浏览器统一 OAuth2 + PKCE）
  - `start` 支持可选 PKCE 参数（`client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `state`），按当前 `requestOrigin` 校验同源 `<requestOrigin>/login` 或桌面端回环白名单；`callback` 在登录/建号后透传 `requestOrigin` 签发一次性 PKCE `code` 并 `302` 回跳 `redirect_uri?code=...&state=...`（官网随后于 `/login` 调 `POST /api/v1/auth/oauth/token` 换取 Web JWT 会话）。

### 3.4 会话查询与登出

- **`GET /api/v1/auth/me`**：返回 `{ user, activeSpace, spaces, isAdmin }`；`isAdmin: boolean` 仅对交互式用户会话（拒收 `rses_` Runner 令牌）实时匹配 `WISLE_ADMIN_USER_IDS`、`WISLE_ADMIN_EXTERNAL_SUBJECTS`（`<providerId>:<subject>`）及经第三方 IdP 验真（`emailVerified === true` 且非 `@users.noreply.wisle.local`）的 `WISLE_ADMIN_EMAILS` 判定（用于官网 `/account` 决定是否展示后台入口）。
- **`POST /api/v1/auth/logout`**：请求 `{ "refreshToken"?: "rt_..." }`，吊销当前会话与对应 `refreshToken`。**注**：登出仅失效用户会话（桌面清理 `cloud-session.json`），**不会吊销**已登记的本机设备隧道凭证（`cloud-devices.json` 保留为 `signed_out`）。

### 3.5 JWT Claims 契约

- 算法：`HS256`（自建服/Phase 1 默认）或 `EdDSA`/`RS256`（生产托管可选）。
- 标准载荷：
  - `iss`: `serverId`
  - `sub`: `userId`（即 `actor_user_id`）
  - `sid`: `authSessionId`
  - `spaceId`: 当前默认或激活 Space ID
  - `iat` / `exp` / `jti`

---

## 4. User & Space RBAC（双身份边界隔离）

### 4.1 `execution_owner_id` 与 `actor_user_id` 强制分离

为支撑个人单租户与最多 10 人的团队协作 Space，服务端在所有会话执行、工具调用、凭据读取、Sandbox 与 GitHub App 操作审计记录中，**强制分离**以下两个字段：

| 字段 | 含义 | 来源与不可变性 |
| --- | --- | --- |
| `actor_user_id` | 发起当前动作的自然人用户 ID（发消息、审批 `Needs You`、请求模型、操作 Git） | 必须来自已验签 JWT 的 `sub` 或已鉴权 IM 单人门禁身份；禁止客户端伪造 |
| `execution_owner_id` | 该次执行的凭据拥有者、额度计费主体与沙箱资源归属主体 | 个人 Space 固定为 `space.ownerUserId`；团队 Space 按操作取个人连接拥有者或 Space 共享配置指定的主体（通常为 `space.ownerUserId`） |

### 4.2 Space 角色矩阵

| 角色 | 查看 Space/会话 | 发起推理/运行 | 管理成员 | 写入/删除 Space 共享凭据 | 管理设备/Standing Grant |
| --- | --- | --- | --- | --- | --- |
| `owner` | 是 | 是 | 是 | 是 | 是 |
| `admin` | 是 | 是 | 是（不可移除 owner） | 是 | 是 |
| `member` | 是 | 是 | 否 | 否 | 仅自有设备 |
| `viewer` | 是（只读） | 否 | 否 | 否 | 否 |

### 4.3 Space 管理接口

- **`GET /api/v1/spaces`**：列出当前用户所属全部 Space 及角色（含 `sandboxMachineSize`: `"s_1c2g" | "m_2c4g"`、`sandboxMachineSizeExplicit`: `boolean`、`sandboxConfigAllowed`: `boolean`；未显式覆盖的 Space 在开启订阅门禁时自动解析为 Space Owner 当前方案的默认规格，例如 Max 默认 `"m_2c4g"`）。
- **`POST /api/v1/spaces`**：创建团队 Space（Phase 1 限制 `maxMembers <= 10`）。
- **`PATCH /api/v1/spaces/:spaceId/sandbox-config`**：更新 Space 显式云端沙箱机器规格（`{ "machineSize": "s_1c2g" | "m_2c4g" }`）；仅 `owner` / `admin` 可调用，在开启订阅强制门禁（`subscriptionEnforce === true`）时校验方案许可并置 `sandboxMachineSizeExplicit = true`，返回更新后的 `SpaceSummary`。
- **`GET /api/v1/spaces/:spaceId/members`**：列出成员与角色。
- **`POST /api/v1/spaces/:spaceId/members`**：添加/更新成员角色（需 `owner` / `admin`，且总成员上限校验）。
- **`DELETE /api/v1/spaces/:spaceId/members/:userId`**：移除成员（不可移除 `owner`）。

---

## 5. 凭据保险箱与模式 A OAuth Token Broker

### 5.1 加密与零明文原则

- **可控同步**：默认关闭，桌面端仅在用户对某条模型连接显式开启「同步到云端」时上传；服务端永不主动触发本地扫描。
- **独立主密钥加密**：服务端使用环境变量 `CREDENTIALS_MASTER_KEY`（32 字节密钥，与 JWT 签名密钥物理隔离）对凭据载荷执行 **AES-256-GCM** 加密，每次写入生成独立 12 字节随机 IV 与 16 字节 AuthTag，并以 `${credentialId}:${scope}:${ownerUserId}:${spaceId ?? ''}` 作为 GCM AAD 绑定上下文防止密文跨租户挪用。
- **零明文回传铁律**：`GET /api/v1/credentials` 与 `GET /api/v1/credentials/:id` **永远不返回** `apiKey`、`refreshToken`、`clientSecret` 或解密后完整载荷，仅返回：
  ```json
  {
    "id": "cred_01J...",
    "scope": "personal",
    "ownerUserId": "usr_...",
    "spaceId": null,
    "provider": "deepseek",
    "modelPattern": "*",
    "authKind": "oauth",
    "label": "DeepSeek 订阅账号",
    "maskedPreview": "sk-...8f2a",
    "status": "active",
    "expiresAtMs": 1796103600000,
    "createdAtMs": 1796100000000,
    "updatedAtMs": 1796100000000
  }
  ```

### 5.2 凭据 CRUD 接口

- **`POST /api/v1/credentials`**：写入或更新一条凭据记录。
  - 请求：
    ```json
    {
      "scope": "personal",
      "spaceId": null,
      "provider": "deepseek",
      "modelPattern": "*",
      "authKind": "api_key",
      "label": "My DeepSeek Key",
      "secret": {
        "apiKey": "sk-live-..."
      }
    }
    ```
    当 `authKind = "oauth"` 时，`secret` 为 `{ "accessToken": "...", "refreshToken": "...", "expiresAtMs": 1796103600000, "tokenUrl": "...", "clientId": "...", "scopes": [...] }`。
- **`GET /api/v1/credentials`**：查询个人及当前 Space 可见凭据元信息列表（绝无明文）。
- **`GET /api/v1/credentials/:id`**：查询单条凭据元信息（绝无明文）。
- **`DELETE /api/v1/credentials/:id`**：物理清除云端密文记录（执行 `DELETE FROM credentials WHERE id = ?`）。
  - 查询参数 `?revokeUpstream=false`（默认 `false`）：彻底分离「取消云同步/移除记录」与「吊销上游令牌」；仅当显式传 `revokeUpstream=true` 且上游支持 revocation 时才吊销上游令牌。

### 5.3 模式 A OAuth Token Broker：`POST /api/v1/credentials/:id/access-token`

用于消除轮换式 Refresh Token 在桌面端与云端并发互踢的问题。云端作为**唯一刷新权威**：

- **接口**：`POST /api/v1/credentials/:id/access-token`（亦接受可选 `{ "minTtlSec": 300 }`，服务端硬下限 `>= 300` 秒即 `> 5min`）。
- **核心行为**：
  1. 校验调用者权属（仅个人 Owner、被授权的 Space 执行器或已绑定的本机可信设备可取短期访问令牌）。
  2. 解密当前密文记录。若非 `oauth` 类型（如 `api_key`），拒绝或仅限云端内部执行器直接解析（对桌面端 Broker 默认仅下发 OAuth 短期 `access_token`）。
  3. 检查 `expiresAtMs - now > 300_000`（5 分钟安全窗）：
     - 满足时直接返回当前 `accessToken` 与 `expiresAtMs`、`refreshed: false`；**响应中绝不附带 `refreshToken`**。
     - 若剩余有效期 `<= 300_000` ms 或已过期：进入 **DB 租约互斥刷新**：
       - 在数据库执行原子条件抢锁：`UPDATE credentials SET refresh_lease_owner = :holder, refresh_lease_until_ms = :leaseUntil WHERE id = :id AND (refresh_lease_until_ms IS NULL OR refresh_lease_until_ms < :now) AND refresh_version = :expectedVersion`。
       - **抢锁成功者（唯一线程/实例）**：向上游 OAuth Server 发起仅 1 次 `refresh_token` 换取请求，成功后用新版本密文覆盖入库（`refresh_version = refresh_version + 1` 并释放租约），返回新 `accessToken`（`refreshed: true`）。
       - **未抢到锁的并发请求**：不向上游发刷新请求，短暂退避等待 DB 中 `refresh_version` 递增或租约释放后直接读取最新密文返回同一新鲜 `accessToken`（`refreshed: false`）；超时仍未释放则返回 `503 CREDENTIAL_LEASE_TIMEOUT`。
       - 若上游返回 `invalid_grant` / `400`/`401` 永久错误：标记 `status = "reauth_required"`，清除旧刷新凭据，释放锁并返回 `409 CREDENTIAL_REAUTH_REQUIRED`。

**响应：**

```json
{
  "ok": true,
  "data": {
    "credentialId": "cred_01J...",
    "provider": "deepseek",
    "accessToken": "eyJ...",
    "tokenType": "Bearer",
    "expiresAtMs": 1796107200000,
    "expiresInSec": 3600,
    "refreshed": true
  }
}
```

### 5.4 HTTP MCP 云端 OAuth 回调与加密托管

解决无头云端沙箱无法接收 `127.0.0.1` OAuth 回调的问题：

- **`POST /api/v1/mcp-oauth/start`**（需 Bearer JWT；`scope: "space"` 需 `owner`/`admin`）
  - 生成高熵 `state` 与 PKCE `S256` `code_verifier`（以 AES-256-GCM 加密暂存于 `mcp_oauth_states`，10 分钟 TTL），返回上游 `authorizeUrl` 与云端 `redirectUri`（`<origin>/api/v1/mcp-oauth/callback`）。
- **`GET /api/v1/mcp-oauth/callback`**（浏览器回调端点，不依赖 JWT）
  - 原子校验并一次性消费 `state` 防 CSRF 与重放，解密 `code_verifier` 向 MCP 上游换取 OAuth Token，随后以 AES-256-GCM 存入凭据保险箱（`authKind: "oauth"`）并支持经 `POST /api/v1/credentials/:id/access-token` 单点刷新；响应绝不回传明文令牌。

### 5.5 沙箱凭据接口：`POST /api/v1/runner/desktop/cloud-credentials`

供云端沙箱内的 `cloud-credential-decorator` 查询 Mode A 云端凭据（动作：`resolve-ref`、`describe-ref`、`read-record`、`list-records`）：

- **鉴权约束**：仅接受沙箱控制令牌（`rses_` 会话），普通用户登录 JWT 返回 `403 AUTH_FORBIDDEN`（`details.reason = "runner_session_required"`）。请求始终绑定令牌所属 `activeSpaceId`；若请求体传入 `spaceId` 且与绑定空间不一致，返回 `403 RBAC_SPACE_ACCESS_DENIED`。
- **空间凭据范围**：
  - 个人空间（`kind: "personal"`）：保持个人凭据优先、空间凭据其次的顺序，响应字段不变。
  - 团队空间（`kind: "team"`）：只读取当前空间的有效空间凭据，不读取任何成员或所有者的个人凭据。
- **团队空间新增响应字段**（保持 HTTP `200` 与 `{ "ok": true, "hit": false }`，个人空间不附加）：
  - `localFallback: false`：指示沙箱不再回退至本地卷保存的模型密钥。适用于团队空间中 `resolve-ref` / `describe-ref`（匹配内置模型环境变量名时未命中）、`read-record`（`llm-pi-ai/<provider>` 未命中）以及 `list-records`（命中与否均返回）。非模型凭据（如 `GITHUB_TOKEN`、`mcp/*`）不附加。
  - `reason: { "code": "SPACE_CREDENTIAL_NOT_CONFIGURED" | "CREDENTIAL_REAUTH_REQUIRED", "message": "..." }`：仅在团队空间的 `resolve-ref`（内置模型环境变量名）与 `read-record`（`llm-pi-ai/<provider>`）未命中、且同别名组不存在有效空间凭据时返回。

---

## 6. 三级模型路由解析

### 6.1 优先级规则

云端与设备联动推理路由按不可颠倒的三级优先级解析：

1. **Level 1 (`personal`)**：`actor_user_id` 个人保险箱中匹配目标 `(provider, model)` 且 `status = "active"` 的连接。
2. **Level 2 (`space`)**：目标 `spaceId` 下管理员共享、匹配 `(provider, model)` 且 `status = "active"` 的连接（此时 `execution_owner_id` 记为该凭据的拥有者或 Space Owner）。
3. **Level 3 (`server_default`)**：服务端配置的默认平台额度池；**若用户请求或 Space 策略设置 `blockServerFallback: true`，则禁止回退至 Level 3**，返回 `403 MODEL_FALLBACK_BLOCKED`。

### 6.2 解析接口

- **`POST /api/v1/model-routes/resolve`**
  - 请求：`{ "spaceId": "spc_...", "provider": "deepseek", "model": "deepseek-chat", "blockServerFallback": false }`
  - 响应：
    ```json
    {
      "ok": true,
      "data": {
        "source": "personal",
        "credentialId": "cred_01J...",
        "provider": "deepseek",
        "model": "deepseek-chat",
        "actorUserId": "usr_alice",
        "executionOwnerId": "usr_alice",
        "fallbackBlocked": false
      }
    }
    ```
- **`GET /api/v1/model-routes?spaceId=...`**：汇总当前用户在该 Space 下的有效模型目录及每条模型的实际路由来源（`personal | space | server_default`），供 UI 模型选择器展示，不含密钥。

---

## 7. Sandbox、Session、Handoff 与 GitHub App API

### 7.1 Space 运行时生命周期

控制面（`Wisle-Cloud` API 网关）与执行面严格分离，**严禁单 Node 进程混跑多租户 Agent 循环**：
- 官方云：`1 active Space/Sandbox = 1 独立容器/MicroVM + 持久块存储卷（支持休眠与唤醒）`。
- 自建服：按 `spaceId` 派生独立 OS 子进程 Runner（隔离 `DSH_HOME`、工作目录与最小环境变量白名单）。

接口清单：
- `POST /api/v1/spaces/:spaceId/runtime/start`（支持 `{ "mode": "cloud_sandbox" | "self_hosted_process", "targetDeviceId"?: "..." }`；在 `serverMode === "official"` 或 `subscriptionEnforce === true` 时禁止 `self_hosted_process`，统一返回 `403 AUTH_FORBIDDEN`）
- `POST /api/v1/spaces/:spaceId/runtime/stop`
- `POST /api/v1/spaces/:spaceId/runtime/wake`
- `GET /api/v1/spaces/:spaceId/runtime/status`（返回 `{ state: "stopped"|"starting"|"running"|"sleeping"|"error", executionMode, runnerId, port?, pid?, upstreamBaseUrl?, dshHomeDir?, restartCount?, actorUserId, executionOwnerId, lastActiveAtMs }`）
- `ALL /spaces/:spaceId/api/*`：经 Space RBAC 鉴权的 HTTP 反向代理（剥离控制面认证头，注入 `x-wisle-space-id` / `x-wisle-actor-user-id` / `x-wisle-execution-owner-id` 并转发至目标 Space Runner 独立回环端口；空闲休眠状态在非 `viewer` 请求时自动唤醒）。
- `WSS /spaces/:spaceId/api/remote.mux`：经 Bearer JWT（Header 或 `Sec-WebSocket-Protocol: wisle.v1, bearer.<jwt>`）与 Space 写权限校验的双向 WebSocket 透传代理。

*(注：自建服模式下按 `spaceId` 隔离 `DSH_HOME=<dataDir>/spaces/<spaceId>`，注入最小安全环境变量白名单与 `DSH_CLOUD_ISOLATED_HOME=1`，支持空闲自动回收与异常崩溃退避自愈。)*

### 7.2 会话、SSE 账本与 Portable Bundle 导入导出

- `GET /api/v1/spaces/:spaceId/sessions`
- `POST /api/v1/spaces/:spaceId/sessions`
- `GET /api/v1/spaces/:spaceId/sessions/:sessionId/events`（SSE 流，支持 `Last-Event-ID` 或 `?afterSeq=<n>` 增量补发；所有事件携带 `cloud::<spaceId>::<seq>` 事件 ID）
- `POST /api/v1/spaces/:spaceId/sessions/import`（导入符合 `portable-session-bundle-v1.md` 的会话包；支持输入 `gzip` 或 `zstd` 载荷并在入库前统一规范化重算为 `gzip` 自洽 manifest 与 `byteSize`）
- `GET /api/v1/spaces/:spaceId/sessions/:sessionId/export`（导出 Portable Session Bundle）

### 7.3 Handoff 快照暂存服务

支撑云端沙箱 ⇄ 本机 Worktree 无损移交：
- `POST /api/v1/spaces/:spaceId/handoffs`：创建 Handoff 元数据及差分快照上传/暂存记录（含 `baseCommitSha`, `logicalRepoKey`, `branch`, `bundleSha256`, `patchBytes`, `untrackedFiles`）。
- `GET /api/v1/spaces/:spaceId/handoffs/:handoffId`：拉取快照元数据与受权下载载荷。
- `DELETE /api/v1/spaces/:spaceId/handoffs/:handoffId`：释放暂存快照。
- `POST /api/v1/handoffs/:id/pack`：上传 Git Packfile 二进制载荷（支持 `X-Wisle-Pack-Sha256` 校验、单包体积上限校验、Space RBAC 隔离与 TTL 过期自动回收；`X-Wisle-Space-Id` 或 `?spaceId=` 指定所属 Space）。
- `GET /api/v1/handoffs/:id/pack`：下载 Packfile 原始字节流（服务端读取前重新校验 SHA-256 完整性并返回 `X-Wisle-Pack-Sha256`、`X-Wisle-Space-Id` 响应头）。
- `DELETE /api/v1/handoffs/:id/pack`：立即释放并物理清理 Packfile。

### 7.4 GitHub App API

- `GET /api/v1/github/installations`：返回当前用户/Space 已关联的 GitHub App Installation 及授权仓库列表。
- `POST /api/v1/github/clone-token`：请求 `{ "spaceId": "...", "installationId": "...", "repository": "owner/repo" }`，返回限定单仓、短期（<= 15 分钟）的克隆/推送 Token（绑定 `actor_user_id` 与 `execution_owner_id` 审计）。
- `POST /api/v1/github/pull-requests`：请求 `{ "spaceId": "...", "installationId": "...", "repository": "owner/repo", "head": "feat/x", "base": "main", "title": "...", "body": "..." }`，代为创建 PR 并返回 PR URL 与编号。

---

## 8. 订阅方案、兑换码与配额结算（Subscription & Billing API）

### 8.1 方案目录与机器规格

- **方案（`SubscriptionPlanId`: `"free" | "pro" | "max"`）**：
  - `free`（`$0` / `¥0`）：`includedComputeMinutes = 0`、`maxConcurrentSandboxes = 0`、`allowCloudSandbox = false`、`allowHandoff = false`、`allowBundleSync = false`、`maxSyncedCredentials = 10`（纯本地桌面与自建服保持完全免费无限制）。
  - `pro`（`$9.9/mo` | `¥49.9/mo`）：`includedComputeMinutes = 18000`、`maxConcurrentSandboxes = 1`、`allowedMachineSizes = ["s_1c2g", "m_2c4g"]`、`defaultMachineSize = "s_1c2g"`、`sandboxDiskGb = 20`、`bundleStorageGb = 5`、`maxSyncedCredentials = 100`。
  - `max`（`$19.9/mo` | `¥99/mo`）：`includedComputeMinutes = 45000`、`maxConcurrentSandboxes = 3`、`allowedMachineSizes = ["s_1c2g", "m_2c4g"]`、`defaultMachineSize = "m_2c4g"`、`sandboxDiskGb = 50`、`bundleStorageGb = 20`、`maxSyncedCredentials = 500`。
- **机器规格（`SandboxMachineSize`: `"s_1c2g" | "m_2c4g"`，以 `s_1c2g` 为 1x 基准）**：
  - `s_1c2g`：1 vCPU、`2g` 内存、256 PIDs、`minuteMultiplier = 1`；超额费率 `$0.05/h`（USD `5` 分/小时）或 `¥0.35/h`（CNY `35` 分/小时）。
  - `m_2c4g`：2 vCPU、`4g` 内存、512 PIDs、`minuteMultiplier = 2`；超额费率 `$0.10/h`（USD `10` 分/小时）或 `¥0.70/h`（CNY `70` 分/小时）。
- **闲置休眠与周期用量结算**：默认空闲休眠阈值为 `300_000ms`（5 分钟），容器休眠期间不产生算力分钟消耗。容器运行期间按周期计费节拍（`WISLE_SANDBOX_BILLING_TICK_MS`，默认 `60_000ms`）按整分钟增量结算并复核当前订阅与余额权益；若套餐到期、余额/配额耗尽或超出方案并发限制，立即停止/驱逐容器并断开 Space WS Proxy / Mobile Gateway 活跃流。
- **三态容器检查与 fail-closed 停机语义**：驱动通过三态 `inspect`（`found | not_found | unknown`）确认容器状态（严格校验 `State` 对象存在且含布尔 `Running` 或非空 `Status`，同时解析有效 `FinishedAt`）；仅在 `not_found` 或 `found && !running` 时确认停机并收敛至 `sleeping`。当 `stop` 失败或 `inspect` 为 `unknown`（含启动恢复阶段）时，**绝不提前收敛为 `sleeping` 或释放并发占位**，而保留 `running` 状态（清空 `upstreamBaseUrl` 并标记 `pendingReconcile`）、持续占用并发配额并在后续 `watchSandboxes`/`tickSandboxes` 待 Docker 恢复后完成接管/驱逐/停机。
- **历史周期归档、跨账户全局锁序与累计超额分段计费**：通过 `subscription_periods` 持久化保存自然到期降级、升级（Pro→Max）及管理员重授权前的历史付费周期；换期（`redeemCode` / `adminGrantSubscription`）与运行中切片结算按账户 `runWithOwnerLock(ownerUserId)` 严格执行全局两级锁序 **`ownerLock(ownerUserId) -> spaceLock(spaceId)`**，换期前通过 `flushRunningUsageUpTo` 强制结清在途切片（未结清时 fail-closed 返回 `503 RUNTIME_UNAVAILABLE` 并阻止换期）。跨周期/跨自然到期的单分片均按规范周期边界精确分段扣除对应周期套餐分钟与累计超额差额（USD 累计每 60 1x 分钟 `5` 分、CNY `35` 分），且预检（运行中优先按 `liveDocker.machineSize` 实机规格倍率校验）与结算使用同一规格倍率（`s_1c2g` 1x / `m_2c4g` 2x）及同一 `quotaLimitCents` 桶内余量口径，结果与此前是否读取过 `/billing/subscription` 无关。
- **待结算持久队列（WAL）、原子提交游标与离线退出尾段补结**：调用 Docker 启动前即先持久化 `starting` 与初始计费游标（`billingRunId` / `runningStartedAtMs` / `lastBilledAtMs` / `sliceSeq` / `entitlementPeriodStartMs`），并在单调递增 `maxAllocatedSliceSeq` 约束下保证切片永不覆写（`onConflictDoNothing`）与序号不复用。`settleSandboxUsage` 在同一 SQLite `immediate` 事务内原子完成：**删除 `pending_sandbox_settlements`、写/重放 `usage_records`（落库 `slice_ended_at_ms` 与 `actor_type="system"`）并推进 `space_runtimes` 已提交游标**，返回 `committedEndedAtMs`（幂等重放优先回传已提交 `sliceEndedAtMs`）以防崩溃重放吞段；`flushPendingSettlements` 与 `replayPendingSettlements` 均具备单飞互斥链，按数值序 `(executionOwnerId, billingRunId, sliceSeq, startedAtMs, createdAtMs)` 消费，单账户前序失败即跳过该账户后续切片。重启恢复遇到 `not_found` 或 `found && !running` 且存在未结清运行游标时，先按 `FinishedAt` 或受控回退时间戳计算 `exitAtMs` 并完成尾段 `unexpected_exit` 持久化/结算后再允许收敛 `sleeping`；若权益复核抛出 `SUBSCRIPTION_REQUIRED`/`PLAN_LIMIT_EXCEEDED`/`QUOTA_EXCEEDED`/`AUTH_FORBIDDEN`（对应 `4402`/`4403`）或非预期异常（对应 `4503`）则精确传递驱逐错误码。
  - **磁盘规格说明**：`sandboxDiskGb` 通过容器标签 `wisle.disk_gb` 传递；启用 `WISLE_SANDBOX_ENFORCE_STORAGE_OPT` 时对容器可写层注入 `--storage-opt size=<N>G`。持久化命名卷 `wisle_space_<spaceId>` 的绝对存储上限需结合生产宿主卷/CSI 存储配额共同约束。
- **降级与超限存量策略**：当账户降级为 `free` 或因历史写入超出当前方案 `bundleStorageGb` / `maxSyncedCredentials` 上限时，已存在的 Portable Bundle / CAS 附件及已同步凭据**保持只读可读与可删除**（便于用户导出迁移或自行清理释放额度），同时拦截新的 Bundle 导出/导入、CAS 附件上传（`402 SUBSCRIPTION_REQUIRED` / `403 PLAN_LIMIT_EXCEEDED`）及新凭据写入，且云端 Agent 执行类请求不会因本地设备在线而被豁免。
- **门禁开关与默认执行模式**：`WISLE_SUBSCRIPTION_ENFORCE` 在 `serverMode === "official"` 下默认开启（`true`），在 `self-hosted` 下默认关闭（`false`）；当 `serverMode === "official"` 或 `subscriptionEnforce === true` 时，`defaultExecutionMode` 默认采用 `"cloud_sandbox"` 且禁用 `"self_hosted_process"`。仅在开启门禁时对云端沙箱（含 `runtime/start`、`runtime/wake`、HTTP/WS Space 代理与 Mobile Gateway 自动拉起/云端执行 RPC）、Handoff、Bundle/CAS 附件存储容量与凭据同步上限实施订阅校验。

### 8.2 公开与用户接口

- **`GET /api/v1/billing/plans`**：无须鉴权。返回 `{ plans, machineSizes, enforcementEnabled }`。
- **`GET /api/v1/billing/account`**（需 Bearer JWT，支持 `?spaceId=...`）：返回钱包账户字段（`accountId`, `ownerUserId`, `balanceCents`, `currency`, `quotaLimitCents`, `usedThisPeriodCents`, `status`, `periodStartMs`）并内嵌 `subscription: SubscriptionSummaryView`。
- **`GET /api/v1/billing/subscription`**（需 Bearer JWT，支持 `?spaceId=...`）：独立查询当前用户或指定 Space 所属计费主体的 `SubscriptionSummaryView`。
- **`POST /api/v1/billing/redeem`**（需 Bearer JWT）：请求 `{ "code": "WSL-PRO-...", "spaceId"?: "..." }`。
  - 按 `code.trim().toUpperCase()` 计算 SHA-256 哈希核销；同一用户不可重复兑换同一兑换码（`409`），禁用/过期/达到最大兑换次数的兑换码返回 `400` / `409`，高阶有效方案（如未过期 Max）拒绝兑换低阶 Pro 码（`409`）。
  - 同方案续期顺延 `currentPeriodEndMs` 并按 `Math.max(1, Math.round(durationDays / 30)) * plan.includedComputeMinutes` 累加时长；Pro→Max 升级切换至 Max，结转剩余分钟数（`includedComputeMinutes = Math.max(remainingOld + grantedMaxMinutes, grantedMaxMinutes)`、`usedComputeMinutes = 0`）并保留较长有效期（`currentPeriodEndMs = Math.max(existingPeriodEndMs, now + durationMs)`）。
  - 写入 `billing_ledger` 审计记录（`kind: "adjustment"`, `amountCents: 0`, `actorType: "user"`），返回 `{ subscription, redemption }`。
- **`GET /api/v1/billing/ledger`**（需 Bearer JWT）：查询账户流水记录分页；每条记录返回 `actorType`（`"user" | "admin_token" | "system"`）以区分用户自助操作、Admin Token 管理操作（`adminTopup`/`adminRecordUsage`/`adminGrantSubscription`）与自动沙箱计费（`usage_records` 同步暴露 `actorType` 与可空 `sliceEndedAtMs`）。
- **`POST /api/v1/billing/topup`** / **`POST /api/v1/billing/usage`** / **`POST /api/v1/billing/quota`**：
  - 在 `subscriptionEnforce === false`（自建服/无强制订阅）模式下需 Bearer JWT（仅限本人/Space Owner）；
  - 在 `subscriptionEnforce === true`（官方云/强制订阅）模式下**强制使用 Admin Token 鉴权**（支持传 `ownerUserId` 或 `spaceId`），普通用户 JWT 请求统一返回 `403 AUTH_FORBIDDEN`，防止自助无限充值或自改冻结状态；Admin Token 记账写入 `actorType: "admin_token"`。

### 8.3 管理员接口（Admin Token 鉴权）

管理员接口支持双轨鉴权：校验 `X-Wisle-Admin-Token` / `Authorization: Bearer <adminApiToken>`（对应 `WISLE_ADMIN_API_TOKEN` 恒定时间摘要比对，写 `actorType: "admin_token"`），或校验交互式用户 `Authorization: Bearer <jwt>` 是否命中可信管理员白名单（`WISLE_ADMIN_USER_IDS`、`WISLE_ADMIN_EXTERNAL_SUBJECTS` `<providerId>:<subject>`，或经外部 OAuth/OIDC 验证 `emailVerified === true` 且非 `@users.noreply.wisle.local` 的 `WISLE_ADMIN_EMAILS`；禁止通过未验证密码注册认领白名单邮箱，写 `actorType: "admin_user"`）。当配置白名单且传入有效签名的已过期 JWT 或已吊销会话 JWT 时，分别返回 `401 AUTH_TOKEN_EXPIRED` / `401 AUTH_INVALID_CREDENTIALS`；其余未配置、格式或验签失败的伪造 JWT、`rses_` Runner 控制令牌或非管理员凭据统一 fail-closed 返回 `403 AUTH_FORBIDDEN`：

- **`POST /api/v1/billing/admin/codes`**：请求 `{ "planId": "pro" | "max", "durationDays"?: 30, "count"?: 1, "maxRedemptions"?: 1, "expiresInDays"?: 90, "note"?: "..." }`。仅在创建响应中一次性返回明文 `code`，数据库仅持久化 SHA-256 `codeHash` 与零明文提示 `codeHint`（`WISLE-<PLAN>-<ID6>`）。
- **`GET /api/v1/billing/admin/codes`**：分页查询兑换码元信息（支持 `?planId=&includeDisabled=&status=&q=&limit=&offset=`，永不回传明文 `code`）。
- **`POST /api/v1/billing/admin/codes/:codeHash/disable`**：立即禁用指定哈希兑换码。
- **`POST /api/v1/billing/admin/grants`**：请求 `{ "userId"?: "...", "usernameOrEmail"?: "...", "planId": "free" | "pro" | "max", "durationDays"?: 30, "resetUsage"?: true, "note"?: "..." }`，人工授权或调整指定用户的订阅方案并返回 `{ subscription }`（同步写入 `actorType: "admin_token" | "admin_user"` 的 `billing_ledger` 审计记录；保留 `actor_user_id = ownerUserId` 并将管理员身份记录于 `metadataJson` 与 `admin_audit_logs`）。

---

## 9. 官网管理后台与站点配置 API（Admin Console & Public Site Config）

### 9.1 公开站点配置与可选静态托管

- **`GET /api/v1/site/config`**：无需鉴权（返回 `Cache-Control: no-store`），返回 `{ version, source: "database" | "default", updatedAtMs, config }`（不暴露 `updatedByLabel` 操作者身份），供官网首页动态水合 Windows / macOS / Android 下载版本与 GitHub / CNB 镜像地址，以及全站公告横幅（数据库无有效修订时回退到最近有效修订或静态默认配置 `version: 0, source: "default"`）。
- **可选静态托管（`WISLE_SITE_DIR`）**：配置后服务 `/`, `/login`, `/register`, `/account` 返回 `index.html`，`/admin`, `/admin/`, `/admin.html`（大小写不敏感）返回独立页面 `admin.html`（附加 `X-Frame-Options: DENY` 与 `Referrer-Policy: same-origin`，`HEAD` 仅返回响应头），并严格保留 `/api*`, `/spaces*`, `/mobile*`, `/auth/authorize*`, `/healthz`, `/readyz`, `/metrics` 后端路由优先级与目录穿越/隐藏段拦截（含 `realpath` 解析后的相对路径隐藏段重检）。

### 9.2 管理后台接口（`/api/v1/admin/*`，双轨管理员鉴权）

以下接口均挂载 `createRequireAdminMiddleware`（支持可信白名单管理员 JWT 与 `WISLE_ADMIN_API_TOKEN`），所有数据库内写操作均与审计表 `admin_audit_logs` 同事务原子提交；`admin_audit_logs` 在 SQLite 与 PostgreSQL 层均受 `BEFORE UPDATE/DELETE` append-only 触发器保护（仅允许在 `users` 行已级联删除时由 `ON DELETE SET NULL` 置空 `actor_user_id`）。外部副作用操作（`sandbox.evict` / `wal.replay`）在执行前写入 `*.requested` 意向审计并携带 `operationId`，完成后记录最终 `succeeded` / `*.failed` 审计：

- **`GET /api/v1/admin/session`**：返回 `{ actor, serverId, serverMode, subscriptionEnforce }`。
- **`GET /api/v1/admin/overview`**：返回全局用户数、空间数、各等级订阅分布、运行中沙箱数、设备与在线数、`pending_sandbox_settlements` + 内存 WAL 积压及进程运行指标。
- **`GET /api/v1/admin/audit-logs`**：按 `action` / `actorLabel` / `targetType` / `targetId` 过滤并分页查询管理审计日志。
- **订阅与兑换码**：`GET /api/v1/admin/codes`（支持 `planId` / `includeDisabled` / `status` / `q` / `limit` / `offset`）、`POST /api/v1/admin/codes`、`POST /api/v1/admin/codes/:codeHash/disable`、`POST /api/v1/admin/grants`。
- **用户与钱包账本**：
  - `GET /api/v1/admin/users`（纯只读投影，支持 `q` / `planId` / `walletStatus` / `limit` / `offset`）。
  - `GET /api/v1/admin/users/:userId`（纯只读聚合用户基础信息、外联身份、Spaces、订阅快照/历史周期/兑换记录、钱包、设备及运行时）。
  - `POST /api/v1/admin/users/:userId/wallet/topup`、`POST /api/v1/admin/users/:userId/wallet/usage`（强制要求调用方提供非空 `body.idempotencyKey` 或 `Idempotency-Key` 请求头，缺失返回 `400 VALIDATION_ERROR`）、`POST /api/v1/admin/users/:userId/wallet/quota`（含 0 分 `adjustment` 账本记录并强制保留客户计费行外键安全）。
  - `GET /api/v1/admin/ledger` 与 `GET /api/v1/admin/usage`（支持 `ownerUserId` / `spaceId` / `kind` / `actorType` / `q` / `limit` / `offset` 过滤）。
- **运行时运维**：
  - `GET /api/v1/admin/sandboxes`（支持 `state` / `mode` / `q` / `includeOrphans`）与 `POST /api/v1/admin/sandboxes/:spaceId/evict`（严格遵守 `ownerLock -> spaceLock`；Docker `stop`/`inspect` 失败或离线尾段切片未结清/未落 WAL 前 fail-closed 返回 `503 RUNTIME_UNAVAILABLE` 并保留运行行与计费游标；按运行代次/状态转换幂等触发至多一次 WS 驱逐通知）。
  - `GET /api/v1/admin/devices` 与 `POST /api/v1/admin/devices/:deviceId/revoke`（审计落库提交后吊销设备并关闭活跃 WSS 隧道）。
  - `GET /api/v1/admin/wal` 与 `POST /api/v1/admin/wal/replay`（单飞 WAL 重放，返回 `beforeCount` / `settledCount` / `remainingCount` / `remainingDb` / `remainingInMemoryCount` / `coalesced`）。
- **官网发布与公告**：
  - `GET /api/v1/admin/site-config`（返回 `{ version, source: "database" | "default" | "corrupted_fallback", corrupted, updatedAtMs, updatedByLabel, config }`；即使最新修订损坏仍保留真实并发 `version` 以支持 CAS 修复发布）与 `GET /api/v1/admin/site-config/revisions`（读取修订历史表 `site_config_revisions`）。
  - `PUT /api/v1/admin/site-config`：请求 `{ config, expectedVersion? }`；仅允许 `https:` / `http:` 外链或公告单斜杠相对路径（禁止 `javascript:`、`data:`、`//` 及路径规范化后产生 `//` 前缀的相对 URL）；支持 `expectedVersion` 乐观锁校验（版本不匹配返回 `409`）。

---

## 10. 联邦节点目录与 OIDC 身份提供方（Federated Nodes & OIDC IdP）

当 `WISLE_OIDC_IDP_ENABLED=true`（`official` 模式默认开启，`self-hosted` 默认关闭）时，服务端充当标准 OIDC Identity Provider（RS256 + S256 PKCE），支持用户在官方账号下登记自建 `Wisle-Cloud` 节点并通过统一账号直连登录。

### 10.1 用户已关联节点目录（`/api/v1/linked-servers/*`，需用户 Bearer JWT，禁止 Runner Token）

- **`GET /api/v1/linked-servers`**：返回 `{ enabled, oidcIssuer, servers }`（`servers` 按创建时间升序排列，永不返回明文密钥或哈希）。
- **`POST /api/v1/linked-servers`**：请求 `{ "name", "serverOrigin", "serverId"?, "oidcProviderId"?, "allowAnyWisleUser"? }`。校验纯 `http:`/`https:` origin（单用户上限 20 条），生成唯一 `oidcClientId`（`woc_...`）与一次性明文 `oidcClientSecret`（`wos_...`，数据库仅存 SHA-256 哈希），绑定精确回调地址 `${serverOrigin}/api/v1/auth/external/${oidcProviderId}/callback`，并返回可直接粘贴至自建节点 `.env` 的 `oidcEnvSnippet`。
- **`PATCH /api/v1/linked-servers/:id`**：允许节点所有权人更新 `name`、`serverId` 或 `allowAnyWisleUser`。
- **`POST /api/v1/linked-servers/:id/rotate-secret`**：立即轮换 `oidcClientSecret`（旧密钥即时失效）并返回新 `oidcEnvSnippet`。
- **`DELETE /api/v1/linked-servers/:id`**：删除关联节点并级联清理未消费授权码。

### 10.2 标准 OIDC IdP 端点

- **`GET /.well-known/openid-configuration`** 与 **`GET /.well-known/jwks.json`**：发布标准 OIDC Discovery 元数据与持久化在 `oidc_idp_keys`（AES-256-GCM 加密私钥）的 RS256 公钥集合。
- **`GET /oidc/authorize`** 与 **`POST /oidc/authorize`**：校验注册 `client_id`、精确 `redirect_uri`、PKCE `S256`、`state` 与 `nonce`；响应头附带 `X-Frame-Options: DENY` 与 `Content-Security-Policy: ...; frame-ancestors 'none'` 防点击劫持。`GET /oidc/authorize` 根据 `authMethods` 与已配置外部 OAuth 提供方渲染第三方登录按钮（指向 `/oidc/external/:provider/start`）及仅在启用 `password` 时渲染密码表单；`POST /oidc/authorize` 支持用户 Bearer JWT（拒绝 `rses_` Runner Token）或密码认证；当 `!allowAnyWisleUser` 时仅允许登记人本人授权，签发 120 秒单次授权码。
- **`GET /oidc/external/:provider/start`**：校验合法的 OIDC 授权参数后启动上游外部 OAuth（GitHub/Google/OIDC），并将关联状态记录于 `oidc_idp_external_states`，复用既有回调地址 `GET /api/v1/auth/external/:provider/callback` 完成身份解析并重定向签发 OIDC 授权码（若联机期间关联节点被删除则返回 400 fail-closed）。
- **`POST /oidc/token`**（支持 `client_secret_post` 与 `client_secret_basic`）：校验 `client_secret`、精确 `redirect_uri`、PKCE `code_verifier` 并原子消费单次授权码，签发 RS256 `id_token` 与仅限 `aud: "oidc:userinfo"` 的专用令牌（不可用于 `/api/v1/*` 接口）。仅当账号已验证非合成邮箱时返回 `email_verified: true` 与 `email`，其余场景返回 `email_verified: false` 且省略 `email` 防劫持。
- **`GET /oidc/userinfo`**：验签专用 RS256 userinfo 令牌并回查最新用户资料返回标准 Claims。

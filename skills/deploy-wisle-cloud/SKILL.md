---
name: deploy-wisle-cloud
description: Deploy and verify a self-hosted Wisle-Cloud control plane on a user's own Linux server, including environment secrets, execution engine setup (subprocess or Docker sandbox), systemd service, and Caddy HTTPS/WebSocket reverse proxy. Use when the user asks to deploy Wisle-Cloud, self-host Wisle backend, or connect Wisle clients to their own VPS.
---

# 部署自建 Wisle-Cloud

在用户自有 Linux 服务器部署开源版 `Wisle-Cloud`，完成环境初始化、后台守护、HTTPS 与 WebSocket 反向代理及连通性验收。全程不得在终端、日志或回复中输出 `.env` 密钥原文。

## 1. 宿主机前置检查

在部署目录准备源码前，依次核对以下条件。

- **Node.js** 运行 `node -v`，确认主版本大于等于 22（对齐 `package.json` 的 `engines.node` 要求）。
- **磁盘空间** 执行 `df -h`，启用 Docker 沙箱模式时宿主机可用空间需不少于 10 GiB。
- **域名与端口** 确认目标域名已解析到当前服务器公网 IP，且防火墙仅放行 `80/tcp` 与 `443/tcp`。
- **SQLite 运行时** 当前版本仅 SQLite 方言提供完整事务实现（PostgreSQL 在 `src/app.ts` 仍走 `501` 占位代理），自建部署保持默认 `WISLE_DB_DIALECT=sqlite`。

## 2. 安装依赖与编译产物

从开源仓库克隆代码到目标部署目录（推荐 `/opt/wisle-cloud`），安装依赖并编译至 `dist/server.js`。

```bash
git clone https://github.com/ChisaAlter/Wisle-Cloud.git /opt/wisle-cloud
cd /opt/wisle-cloud
npm ci
npm run build
test -f dist/server.js
```

## 3. 选择执行引擎与沙箱镜像

根据服务器权限与隔离诉求二选一写入 `.env`。

- **轻量进程隔离（`self_hosted_process`，默认推荐）** 无需 Docker，按 Space 隔离本地 `DSH_HOME` 子进程，直接跳过镜像构建。保持 `WISLE_HOST=127.0.0.1` 仅监听本机回环地址。
- **容器隔离（`cloud_sandbox`）** 先运行 `docker info` 确认守护进程可用，再构建默认沙箱镜像 `ghcr.io/wisle-ai/sandbox-harness:v1`（基于 `docker/Dockerfile.sandbox`）。容器通过 `--add-host=host.docker.internal:host-gateway` 回调控制面，因此在 Linux 宿主机需将运行服务账号加入 `docker` 组，并确保 `WISLE_SANDBOX_CONTROL_URL` 指向容器可访问的地址及端口（如将 `WISLE_HOST` 设为网桥地址或 `0.0.0.0` 并通过宿主机防火墙屏蔽外部直接访问 `8787` 端口）。

```bash
node scripts/build-sandbox-image.mjs --dry-run
node scripts/build-sandbox-image.mjs
```

## 4. 生成环境配置与独立密钥

从 `.env.example` 复制创建 `.env` 并收紧文件权限。生成密钥后直接写入文件，不要回显到标准输出。

1. 执行 `cp .env.example .env && chmod 600 .env`。
2. 分别运行两次 `openssl rand -hex 32` 生成两把互不相同的高熵密钥，写入 `WISLE_JWT_SECRET` 与 `WISLE_CREDENTIALS_MASTER_KEY`（`src/config.ts` 强制校验两把密钥物理独立，相同会启动失败）。
3. 设置 `WISLE_SERVER_MODE=self-hosted`、`WISLE_SERVER_ID`（全局唯一标识，如 `srv_<domain_slug>`）、`WISLE_DISPLAY_NAME` 与 `WISLE_PUBLIC_ORIGIN=https://<domain>`。
4. 位于 Caddy 反向代理后方时设置 `WISLE_TRUST_PROXY_HEADERS=true`（若未开启，服务无法区分代理后的真实来源，登录限流会退化为仅按账号计数并在日志输出告警）。

## 5. 配置登录方式

按用户接入习惯设置 `WISLE_AUTH_METHODS` 与外部提供商环境变量（详见 `src/config.ts`）。

- **默认自建账密与 PKCE** 设为 `WISLE_AUTH_METHODS=password,pkce`，无需额外第三方应用配置。
- **接入 GitHub OAuth** 在 `WISLE_AUTH_METHODS` 中追加 `github`，并配置 `GITHUB_CLIENT_ID` 与 `GITHUB_CLIENT_SECRET`。
- **接入通用 OIDC（含鲸屿账号联邦互通）** 在 `WISLE_AUTH_METHODS` 中追加 `oidc`，配置 `OIDC_PROVIDER_ID`、`OIDC_DISPLAY_NAME`、`OIDC_CLIENT_ID`、`OIDC_CLIENT_SECRET` 与 `OIDC_ISSUER`（或显式提供授权、令牌、用户信息与 JWKS 端点）。
  - 若需通过鲸屿官方账号互联（类别 2A），先使用鲸屿账号调用官方端 `POST /api/v1/linked-servers` 登记当前自建实例的 `serverOrigin`（返回字段含 `oidcEnvSnippet`），将该片段直接写入本机 `.env` 并保持 `WISLE_OIDC_IDP_ENABLED=false`（仅官方或身份枢纽节点开启 `WISLE_OIDC_IDP_ENABLED=true`）。

## 6. 启动守护与反向代理

注意 `Wisle-Cloud` 源码不内置 `dotenv` 加载器。手动调试使用 Node 22 原生参数 `node --env-file=.env dist/server.js`，生产环境通过 systemd `EnvironmentFile` 注入变量。

1. 创建不可登录系统账号 `wisle` 并赋予部署目录与 `./data` 读写权限。若选用 `cloud_sandbox`，执行 `usermod -aG docker wisle`。
2. 复制 [wisle-cloud.service](templates/wisle-cloud.service) 到 `/etc/systemd/system/wisle-cloud.service`，按实际路径与运行模式修改后执行 `systemctl daemon-reload && systemctl enable --now wisle-cloud`。
3. 复制 [Caddyfile](templates/Caddyfile) 到 `/etc/caddy/Caddyfile`，将示例域名替换为实际域名后执行 `systemctl reload caddy`。Caddy 默认透传 WebSocket Upgrade，覆盖设备隧道 `/api/v1/devices/tunnel`、移动端网关 `/mobile/v2/ws` 与 `/spaces/*/api/remote.mux`。
4. 如需在同一站点附带自建前端，配置 `WISLE_SITE_DIR`；未配置时根路径 `/` 自动提供默认自建状态页与客户端连接指引。

## 7. 上线验收

逐项执行以下检查并确认全部符合预期。

- `curl -fsS https://<domain>/healthz` 返回 `200` 且包含配置的 `serverId`。
- `curl -fsS https://<domain>/readyz` 返回 `200`。
- `curl -fsS https://<domain>/api/v1/server-info` 返回 `200` 且 `serverMode` 为 `self-hosted`。
- `curl -fsS https://<domain>/` 返回 `200` 自建状态页面。
- `curl -o /dev/null -s -w "%{http_code}\n" https://<domain>/.env` 返回 `404`。
- 在 Wisle 桌面端或移动端「私有服务器」填入 `https://<domain>`，完成注册或 OAuth PKCE 登录并确认设备连接正常。

## 8. 失败处理与数据保护

服务异常退出时先执行 `journalctl -u wisle-cloud -n 100 --no-pager` 检查日志。回滚代码升级前必须保留 `WISLE_SQLITE_PATH` 指向的 SQLite 数据库与 `-wal`/`-shm` 伴生文件，以及 `WISLE_RUNNER_WORKSPACE_ROOT`、`WISLE_HANDOFF_STORAGE_ROOT` 和 `WISLE_BUNDLE_STORAGE_ROOT` 目录，切勿覆盖 `.env` 中的主密钥，否则已加密存储的凭据密文将无法解密。

# Wisle-Cloud

`Wisle-Cloud` 是 [Wisle 客户端](https://github.com/ChisaAlter/Wisle)端云协同架构的开源轻量化控制面与混合执行服务端（仓库地址 `https://github.com/ChisaAlter/Wisle-Cloud`），基于 TypeScript、Hono、原生 `ws` 与 Drizzle ORM 构建，默认采用单文件 SQLite 存储。

## 仓库边界

- **开源控制面** 本仓库包含身份认证、凭据保险箱（AES-256-GCM）、设备出站 WSS 隧道、Space 进程与 Docker 沙箱调度、Portable Session Bundle 同步、Mobile Gateway、通用 OAuth/OIDC 接入以及管理员 API。
- **私有官网与运营前端** 官方落地页、定价与运营管理控制台位于独立私有仓库。自建实例默认不挂载外部官网目录，访问根路径 `/` 时由内建轻量状态页提供服务信息与客户端连接指引；如需挂载外部静态前端目录，可通过环境变量 `WISLE_SITE_DIR` 指定。

## 三种使用模式与自建部署

1. **官方轻量协调节点（`wisle.net`）** 免费提供账号认证、加密凭据同步、设备 WSS 隧道、同账号/跨账号电脑远程互联与联邦 OIDC 入口（官方托管云端沙箱当前暂时关闭，不收取任何订阅费用）。
2. **自建云端并与官方账号 OIDC 互联** 在自有 Linux VPS 部署本仓库后，默认开启完整 `self_hosted_process` / `cloud_sandbox` 云端执行能力且无任何配额收费；可配置通用 OIDC 接入官方账号（`WISLE_AUTH_METHODS=oidc`）或保留默认账密与 PKCE，在 Wisle 客户端一键切换到私有节点。
3. **完全独立自建** 使用默认 `self-hosted` 模式独立运行，不依赖任何官方外部服务，并原生支持同账号与跨账号远程设备互联。

环境变量模板见 [.env.example](.env.example)，给 Agent 或运维人员执行的完整部署指南与 systemd/Caddy 模板见 [deploy-wisle-cloud](skills/deploy-wisle-cloud/SKILL.md)。

## 核心协议规范

- [rest-api-v1.md](docs/protocol/rest-api-v1.md) 定义实例发现、OAuth2 PKCE、User 与 Space RBAC、凭据保险箱、三级模型路由与 Sandbox 接口。
- [device-tunnel-v1.md](docs/protocol/device-tunnel-v1.md) 定义出站 WSS 帧协议、设备六态生命周期与版本门禁。
- [portable-session-bundle-v1.md](docs/protocol/portable-session-bundle-v1.md) 定义会话打包与 SHA-256 附件去重规范。
- [mobile-gateway-v1.md](docs/protocol/mobile-gateway-v1.md) 定义 `WSS /mobile/v2/ws` 移动端网关协议。
- [cloud-confirmation-v1.md](docs/protocol/cloud-confirmation-v1.md) 定义云端交互审批与白名单契约。

## 本地运行与构建

```bash
git clone https://github.com/ChisaAlter/Wisle-Cloud.git
cd Wisle-Cloud
npm ci
npm run typecheck
npm run build
npm test
node --env-file=.env dist/server.js
```

## 沙箱镜像契约、本地构建与验收

沙箱镜像基于公开 `@deepseek-ai/dsh`（版本固定于 `docker/Dockerfile.sandbox`），共享桌面 RPC 契约副本位于 `docker/wisle-sandbox-plugin/rpc-contract.json` 与 `rpc-signature.mjs`，须与桌面仓库 `scripts/cloud-rpc/` 对应文件保持一致。

- **契约与签名校验**：`npm run check:sandbox-contract` 校验契约策略、`Dockerfile.sandbox` 静态约束，并在临时目录安装生产固定版本 `@deepseek-ai/dsh` 的控制器声明，核对全部 14 个必需方法（含 `session/page`）签名均命中 `contract.wire`（同时运行缺失 `session/page` 与篡改签名的负面对照）。镜像构建期也会执行 `verify-runtime.mjs`。
- **清单与能力上报**：构建期生成 `/opt/wisle/harness/rpc-manifest.json`，并由插件 `/healthz` 返回与其一致的 `sessionRpc` 及 `rpcManifest` 信息。能力声明严格按已安装控制器方法推导：`0.3.0-rc.4` 未实现的 `session/ensureBlank`、`session/readOpen`、`session/readPage` 一律声明为不支持（`ensureBlank: false`、`readOpen: false`、`sessionReadMode: 'legacyFollow'`），由客户端按契约回退到 `session/create` / `session/follow` / `session/page`。镜像构建末期会在非 root 用户下启动真实运行时执行自检探针。
- **本地构建（默认，不推送）**：`node scripts/build-sandbox-image.mjs --tag wisle-sandbox-local:test` 仅在本机构建并加载镜像，默认绝不推送任何镜像或仓库；`--dry-run` 仅输出静态校验与构建计划，不调用 Docker。
- **`--push` 先验后推**：`node scripts/build-sandbox-image.mjs --tag <registry>/<image>:<tag> --push` 不会把 `--push` 传给 `docker build`；它先在本机构建镜像并解析镜像 ID，再以 `--network none` 启动仅引用该镜像 ID 的一次性容器执行镜像内 RPC 验收探针（核容器镜像 ID 一致、清理测试容器），随后复核标签仍指向同一镜像 ID，全部通过后才执行 `docker push <tag>`。任一环节失败或标签在验收期间被改动都会拒绝推送。
- **CI 与部署边界**：`.github/workflows/ci.yml` 在 `pull_request` 与 `push` 到 `main` 时运行 typecheck、build、全量 vitest、契约/签名校验、Dockerfile 静态检查以及本机 docker build + 无网络镜像内探针；工作流仅声明 `permissions: contents: read` 且 `persist-credentials: false`，不登录任何镜像仓库、不推送镜像、不部署服务。合并 PR 到 `main` 不会自动更新线上 VPS（生产部署为人工拉取代码并重启 systemd 服务）。

## 开源协议

本仓库代码按 [MIT License](LICENSE) 开源发布。

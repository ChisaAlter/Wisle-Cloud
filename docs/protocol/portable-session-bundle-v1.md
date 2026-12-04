# Portable Session Bundle 协议规范（v1）

- **状态**：已冻结（Frozen v1）
- **定位**：Wisle 跨端（本地桌面 ⇄ `Wisle-Cloud` ⇄ 跨操作系统设备）会话数据迁移、云端归档恢复与离线导入导出的**单一真相源**。
- **核心原则**：**禁止拷贝本机 SQLite 库文件做跨端同步**；禁止把机器私有的绝对 `cwd` 当作强绑定工作区真相。

---

## 1. 打包容器布局

一个 Portable Session Bundle（建议扩展名 `.wisle-bundle.tar.zst` 或标准容器目录）由以下固定结构组成：

```text
session-<sessionId>.wisle-bundle/
├── manifest.json            # 会话元数据、逻辑仓库映射、校验摘要与附件索引
├── events.jsonl.zstd        # Zstandard 压缩的规范化 SessionEvent v4 NDJSON 日志
└── attachments/
    └── blobs/
        └── <sha256[0..1]>/
            └── <sha256>     # 按内容 SHA-256 去重的不可变原始字节块
```

当用于 HTTP 增量同步（导入/导出）时，客户端可先上传 `manifest.json` 探针，通过 SHA-256 去重避免重复上传云端已持有的附件字节块。

---

## 2. `manifest.json` 规范

```json
{
  "bundleVersion": "1.0",
  "sessionId": "ses_01JABC...",
  "spaceId": "spc_01J...",
  "title": "重构云端凭据保险箱",
  "createdAtMs": 1796090000000,
  "exportedAtMs": 1796100000000,
  "sourceRuntime": {
    "kind": "desktop",
    "os": "win32",
    "arch": "x64",
    "harnessFormatVersion": 4,
    "clientVersion": "0.4.0"
  },
  "workspaceRef": {
    "mode": "git-repo",
    "logicalRepoKey": "github.com/wisle-ai/wisle-cloud",
    "gitRemoteUrl": "https://github.com/wisle-ai/wisle-cloud.git",
    "branch": "feat/vault-broker",
    "baseCommitSha": "4e1c8a9d2f7a3e6b8c1d0f4a2e9b7c5d3a1f8e2b",
    "relativeSubdir": ".",
    "legacyCwdHint": "~/Projects/Wisle-Cloud"
  },
  "lineage": {
    "origin": "primary",
    "parentSessionId": null,
    "isSeeded": false,
    "inheritedEventCount": 0,
    "delegationDepth": 0,
    "agentPreset": null
  },
  "modelContext": {
    "provider": "deepseek",
    "model": "deepseek-reasoner",
    "reasoningEffort": "high"
  },
  "eventsDigest": {
    "codec": "zstd",
    "sha256Uncompressed": "a1b2c3...",
    "sha256Compressed": "d4e5f6...",
    "uncompressedBytes": 184320,
    "compressedBytes": 28672,
    "eventCount": 142,
    "firstSeq": 0,
    "lastSeq": 141
  },
  "attachments": [
    {
      "attachmentId": "att_01J...",
      "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "kind": "image",
      "mediaType": "image/png",
      "bytes": 54321,
      "width": 1280,
      "height": 720,
      "originalName": "architecture-diagram.png",
      "storageMode": "bundled"
    }
  ]
}
```

### 2.1 `workspaceRef`（逻辑 repo/branch 映射替代绝对 `cwd`）

`workspaceRef.mode` 枚举及映射规则：

| `mode` | 含义 | 必填字段 | 目标端重绑定策略 |
| --- | --- | --- | --- |
| `git-repo` | Git 代码仓库工作区 | `logicalRepoKey`, `branch`, `baseCommitSha`, `relativeSubdir` | 优先按 `logicalRepoKey` 匹配目标端已登记工作区；缺失时在沙箱或本机通过 GitHub App / `worktree_ensure` 检出对应 `branch` 与 `baseCommitSha`，再拼合 `relativeSubdir` |
| `logical-folder` | 非 Git 命名目录 | `logicalRepoKey`（如 `folder:<name>:<fingerprint>`）, `relativeSubdir` | 提示用户在目标设备映射对应目录，或以只读历史模式打开 |
| `no-directory` | 无目录纯对话会话 | 无 | 直接挂载到空白工作上下文，无需路径绑定 |

**安全铁律**：
- 导出时**必须剥离**源机器的真实用户名目录与绝对盘符（如 `C:\Users\Alice\...`、`D:\Secret\...`），`legacyCwdHint` 仅允许做 UI 提示展示。
- 导入端**严禁**直接把 `legacyCwdHint` 或事件历史里的历史绝对路径送入 `fs.*` / `subprocess` 执行；所有文件引用需经逻辑工作区根目录重定位并受 `workspace-authority` 校验。

---

## 3. `events.jsonl.zstd` 事件日志格式

1. **压缩方式**：标准 Zstandard（RFC 8878）流压缩 UTF-8 NDJSON 文本（每行一个合法 JSON 对象，`\n` 分隔）。
2. **事件模型**：对齐 Harness `SESSION_FORMAT_VERSION = 4`（见 `SessionEvent` 契约）：
   ```json
   {
     "type": "user/message",
     "seq": 3,
     "time": 1796090012345,
     "surfaceOp": "append",
     "sourceEventSeqs": [1, 2],
     "data": { ... }
   }
   ```
   - `seq` 必须从 `0` 开始严格单调连续（`0, 1, ..., lastSeq`）。
   - 必需字段：`type`、`seq`、`time`、`data`。
   - 表面事件（`system/message`, `developer/message`, `user/message`, `assistant/message`, `tool/result`）必须携带 `surfaceOp`；非表面事件不得携带 `surfaceOp`。
   - 未知事件兼容规则：若某事件携带 `ignorable: true`，低版本导入器可安全保留原文跳过解释；若遇到不在已知集合内且未标 `ignorable: true` 的事件，导入器**必须 Fail-closed 拒绝导入**，禁止静默丢弃关键状态事件。
3. **导出脱敏规则**：
   - 绝不将 API Key、OAuth Token、环境变量明文或本地临时凭据路径写入 `events.jsonl.zstd`。
   - 对 `working-directory/change`、`workspace-root/change` 中的路径字段，规范化记录相对工作区路径并保留 `workspaceRef` 版本对齐。

---

## 4. SHA-256 去重附件清单与增量传输

### 4.1 内容寻址去重规范

- `attachments[]` 中每条记录以文件原始或标准化后字节流的 **小写十六进制 SHA-256** 作为全局去重键。
- 图像附件保留 `mediaType`（仅允许 `image/png | image/jpeg | image/webp | image/gif`）、`width`、`height` 与 `bytes`；普通文件保留净化后的 `originalName`（剥离路径分隔符）与 `bytes`。
- 若同一对话引用同一张图片或同一个大文件 10 次，打包容器内的 `attachments/blobs/<prefix>/<sha256>` 仅存储 1 份，所有 `manifest.attachments[]` 条目通过 `sha256` 引用同一 blob。

### 4.2 云端增量导入协议（两阶段去重提交）

1. **去重探针**：`POST /api/v1/spaces/:spaceId/attachments/probe`
   - 请求：`{ "items": [{ "sha256": "...", "bytes": 54321 }] }`
   - 响应：`{ "missing": ["9f86d081..."], "existing": ["3b4c..."] }`
2. **仅传缺失块**：`PUT /api/v1/spaces/:spaceId/attachments/blobs/:sha256`（校验 Content-Length 与服务端重算 SHA-256 一致性；不一致返回 `400 VALIDATION_ERROR`）。
3. **提交会话包**：`POST /api/v1/spaces/:spaceId/sessions/import` 提交 `manifest.json`（及解压或流式上传 `events.jsonl.zstd`），服务端原子校验：
   - `eventsDigest.sha256Uncompressed` 与 `eventsDigest.sha256Compressed`
   - `eventCount` 与 `seq` 连续性
   - `manifest.attachments[]` 引用的全部 `sha256` 均已在本次容器或云端 CAS 池中就绪。

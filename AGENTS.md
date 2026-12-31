# AGENTS.md

本文件定义 `cf-relay` 仓库的开发守则，所有协作者与 AI 代理必须严格遵守。

## 1. 运行时与 API 规范

- **统一使用 Bun**：依赖管理、构建、测试与脚本一律使用 `bun`（`bun install`、`bun run`、`bun test`），不使用 `npm` / `yarn` / `pnpm`。
- **优先 Bun 原生 API**：脚本与测试中统一使用 Bun 原生 API（`Bun.build`、`Bun.file`、`Bun.write`、`Bun.argv`、`Bun.fileURLToPath`、`Bun.CryptoHasher`、`Bun.$` 等），避免引入 `node:fs`、`node:path` 等 Node 兼容模块（仅在 Bun 无等价能力时例外）。
- **Worker 源码零 Node 依赖**：`src/` 下代码运行于 Cloudflare Pages / Workers 边缘环境，只使用 Web Standard API 与 Cloudflare Workers 运行时能力，禁止引入 Node 或 Bun 专属运行时 API。

## 2. 架构与构建约定

- **产物路径不可变更**：Cloudflare Pages Advanced Mode 要求输出目录根路径存在 `_worker.js`，构建脚本固定输出 `dist/_worker.js`（线上推荐使用 `bun run build:min`）。
- **保持模块化职责清晰**：
  - `src/index.ts`：请求入口、路由分发、管理 API 与订阅出口
  - `src/types.ts` / `src/state.ts`：类型定义、常量与集中式运行时状态
  - `src/protocols/`：传输层与协议解析（`ws`、`xhttp`、`grpc`、`parsers`、`stream`）
  - `src/upstream/`：出站连接器与链式隧道（`connector`、`tls-client`、`turn`、`sstp`）
  - `src/utils/`：通用工具、配置读写、订阅热补丁、简体中文伪装页（`pages.ts`）
  - `src/tg-proxy/`：Telegram 代理子模块
- **伪装页面语言**：`src/utils/pages.ts` 默认输出简体中文页面（`<html lang="zh-CN">` 与 UTF-8 编码）。

## 3. 命名与 TypeScript 规范

- **英文规范命名**：函数、变量、参数、内部对象属性与方法统一使用英文 `camelCase`，顶层常量使用 `UPPER_SNAKE_CASE`，类型/接口/类使用 `PascalCase`；禁止新增中文标识符。
- **外部协议字段例外**：KV 与外部管理后台（`edt-pages.github.io/admin`）交互的 `config.json` 中文字段属于外部 wire contract，必须保持原字段名，不得擅自改名。
- **类型检查零告警**：保持 `tsconfig.json` 中 `"noImplicitAny": true`，禁止留存隐式 `any`、冗余 `await`、废弃 API（如 `unescape`）与未使用的变量/导入；新增代码须做到 `tsc --noEmit` 与编辑器 LSP 0 错误、0 警告。

## 4. Worker 运行时安全守则

- **禁止跨请求状态粘滞**：Cloudflare Worker isolate 会在请求间复用模块状态；每个请求进入 `fetch` 时必须从默认常量重算请求级配置（如并发拨号数、调试开关），不得用 `|| runtimeState.xxx` 导致前一次请求污染后续请求。
- **防御式访问 `request.cf`**：访问 `request.cf` 属性一律使用可选链并提供安全默认值（如 `request.cf?.colo || 'HKG'`）。

## 5. 隐私与开源合规

- **公开仓库零敏感信息**：本仓库为公开仓库，严禁在代码、`README.md`、`.env.example`、`tests/` 或提交记录中写入真实个人域名、KV 命名空间名、管理员密码、API Token、个人账号或邮箱；示例统一使用 `node.example.com` 等通用占位符。
- **环境变量同步**：新增或修改 `env.*` 读取时，必须同步更新 `.env.example` 说明文档；真实 `.env` / `.dev.vars` 必须被 `.gitignore` 忽略。
- **许可证与变更日志**：本项目基于 `cmliu/edgetunnel`（GPL-2.0）衍生重构，严禁删除或篡改 `LICENSE`；重要功能或修复须在 `CHANGELOG.md` 顶部补充记录。

## 6. 提交前必检

每次修改完成后，必须依次确认以下检查全部通过：

```bash
bun run check        # tsc --noEmit + bun run build + bun test
bun run build:min    # 验证压缩产物可正常生成
```

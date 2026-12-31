# cf-relay

基于 [cmliu/edgetunnel](https://github.com/cmliu/edgetunnel)（`fc73682`）重构的 **Bun + TypeScript** 模块化工程，编译输出适用于 Cloudflare Pages Advanced Mode 的单文件入口 `dist/_worker.js`（压缩后约 174 KB）。

## 特性

- **协议与传输**：支持 VLESS / Trojan / Shadowsocks，兼容 WebSocket、XHTTP、gRPC。
- **出站与链式代理**：支持直连 TCP Socket、ProxyIP 及 SOCKS5 / HTTP / HTTPS / TURN / SSTP 链式转发。
- **后台与订阅**：内置 `/admin` 管理面板（依赖 KV）与 `/sub` 动态订阅，适配 Clash / Sing-box / Surge / v2rayN / Shadowrocket。

## 快速部署（Cloudflare Pages）

1. **Fork 仓库**：Fork 本仓库至个人 GitHub（或克隆推送至私有仓库）。
2. **创建 KV**：在 Cloudflare 控制台 **Workers KV** 中新建命名空间（如 `relay-kv`）。
3. **创建 Pages 项目**：进入 **Workers 和 Pages → 创建应用程序**，拉到底部点击 **`Looking to deploy Pages? Get started`**（勿选默认 Workers），连接仓库的 `main` 分支：
   - 构建命令：`bun run build:min`（若 Bun 版本不匹配，可加环境变量 `BUN_VERSION=1.5.0` 或改用 `bun run scripts/build.ts --minify`）
   - 输出目录：`dist`
   - 环境变量：添加 `ADMIN`（后台登录密码）
4. **绑定 KV 与域名**：
   - 在项目 **设置 → 绑定**（生产环境）添加 KV 命名空间，变量名必须为大写 `KV`。
   - 绑定自定义二级域名（如 `node.example.com`），完成后访问 `https://node.example.com/admin`。

> 修改环境变量或 KV 绑定后，需在 **部署** 页对最新部署执行 **重试部署（Retry deployment）** 才会生效。

## 常用环境变量

完整列表见 [.env.example](./.env.example)：

| 变量 | 必填 | 说明 |
| --- | :---: | --- |
| `ADMIN` | ✅ | `/admin` 管理后台登录密码 |
| `KEY` | ❌ | 快速订阅路径密钥，访问 `/<KEY>` 直接获取订阅 |
| `UUID` | ❌ | 固定 UUIDv4（留空则由 `ADMIN` + `KEY` 派生） |
| `PROXYIP` | ❌ | 自定义反代 IP（逗号分隔） |
| `URL` | ❌ | 根路径 `/` 伪装目标站点（默认简体中文 nginx 页） |
| `OFF_LOG` | ❌ | 设为 `true` 关闭 KV 访问日志 |

## 本地开发

```bash
bun install          # 安装依赖
bun run check        # 类型检查 + 构建 + 测试
bun run build:min    # 生成压缩产物 dist/_worker.js
```

目录结构：`src/index.ts`（入口路由）、`src/protocols/`（传输与协议解析）、`src/upstream/`（出站连接器）、`src/utils/`（配置/订阅/伪装页）、`src/tg-proxy/`（Telegram 代理）、`scripts/build.ts`（打包脚本）、`tests/worker.test.ts`（冒烟测试）。

## License

遵循 [GPL-2.0](./LICENSE)，基于 [cmliu/edgetunnel](https://github.com/cmliu/edgetunnel) 衍生重构，仅供学习与个人网络测试使用。

# cf-relay

基于 [cmliu/edgetunnel](https://github.com/cmliu/edgetunnel)（commit `fc73682`）重构的 **Bun + TypeScript** 多模块工程，编译输出符合 Cloudflare Pages Advanced Mode 约定的 `dist/_worker.js`。

## 目录结构

```text
├── src/
│   ├── index.ts                # Worker 主入口（fetch 路由、后台 API、订阅分发）
│   ├── types.ts                # Env、Socket、ProxyContext 等类型定义
│   ├── state.ts                # 全局常量与集中式运行时状态
│   ├── protocols/
│   │   ├── ws.ts               # WebSocket 传输与 EarlyData 解码
│   │   ├── xhttp.ts            # XHTTP 传输与填充校验
│   │   ├── grpc.ts             # gRPC 双向流传输
│   │   ├── parsers.ts          # VLESS / Trojan / Shadowsocks 解析与加解密
│   │   └── stream.ts           # TCP/UDP 转发核心、Grain 上下行合包队列
│   ├── upstream/
│   │   ├── connector.ts        # request.fetcher.connect 封装、SOCKS5/HTTP/HTTPS 链式代理
│   │   ├── tls-client.ts       # 内置纯 TS TLS 1.2/1.3 客户端
│   │   ├── turn.ts             # TURN/STUN 隧道连接
│   │   └── sstp.ts             # SSTP 隧道连接
│   ├── utils/
│   │   ├── common.ts           # MD5/SHA224、DoH 查询、Cloudflare 用量、通用工具
│   │   ├── config.ts           # KV 配置加载与请求日志记录
│   │   ├── subscription.ts     # Clash/Sing-box/Surge 订阅热补丁与优选逻辑
│   │   └── pages.ts            # 默认简体中文伪装页面（nginx）
│   └── tg-proxy/
│       └── index.ts            # Telegram 代理入口模块
├── scripts/
│   └── build.ts                # Bun 打包脚本（编译输出 dist/_worker.js）
├── tests/
│   └── worker.test.ts          # 打包产物冒烟与回归测试
├── .env.example                # 完整环境变量参考
├── AGENTS.md                   # 开发守则
├── CHANGELOG.md                # 变更日志（含上游历史）
├── LICENSE                     # GNU General Public License v2.0
└── package.json
```

## 本地命令

```bash
bun install          # 安装类型依赖
bun run typecheck    # TypeScript 类型检查（tsc --noEmit）
bun run build        # 编译输出 dist/_worker.js
bun run build:min    # 压缩编译输出 dist/_worker.js（约 174 KB）
bun test             # 运行测试（测试前需先 build）
bun run check        # 一键执行 typecheck + build + test
```

## Cloudflare Pages 部署配置

- **连接仓库**：在 Cloudflare Pages 选择「连接到 Git」，关联本仓库（`main` 分支）
- **构建命令（Build command）**：`bun run build:min`（推荐压缩产物，体积更小且减少静态特征暴露）
- **构建输出目录（Build output directory）**：`dist`
- **构建环境提示**：如 Cloudflare Pages 默认镜像内置的 Bun 版本与 `bun.lock` 不匹配，可在构建环境变量中添加 `BUN_VERSION=1.5.0`（或跳过依赖安装直接执行 `bun run scripts/build.ts --minify`，打包脚本零第三方运行时依赖）。
- **自定义域名**：绑定你托管在 Cloudflare 的二级域名（例如 `node.example.com`，管理后台为 `https://<your-domain>/admin`）
- **KV 绑定**：设置 → 绑定 → 添加 → **KV 命名空间**
  - 变量名称：`KV`（**必须大写**）
  - KV 命名空间：选择你创建的 KV 命名空间
- **环境变量（生产环境）**：完整清单见 [.env.example](./.env.example)，至少配置：
  - `ADMIN`：后台管理登录密码

> 提示：修改环境变量或绑定 KV 后，需在 Pages「部署」页对最新部署点击 **重试部署（Retry deployment）** 使其生效。

## License

本项目遵循 **GNU General Public License v2.0（GPL-2.0）**，完整协议见 [LICENSE](./LICENSE)。
本仓库基于上游项目 [cmliu/edgetunnel](https://github.com/cmliu/edgetunnel) 衍生修改并保留原许可证及变更溯源。

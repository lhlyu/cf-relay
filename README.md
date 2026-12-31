# cf-relay

基于 [cmliu/edgetunnel](https://github.com/cmliu/edgetunnel)（commit `fc73682`）重构的 **Bun + TypeScript** 模块化工程，编译生成符合 Cloudflare Pages Advanced Mode 约定的单文件边缘入口 `dist/_worker.js`。

## 项目简介

`cf-relay` 是一个运行在 **Cloudflare Pages 边缘网络**上的**无服务器应用层代理中继网关与订阅管理后台**，无需购买 VPS 即可利用 Cloudflare 免费额度搭建个人专属中继服务：

- **多协议与传输层支持**：支持 VLESS / Trojan / Shadowsocks，兼容 WebSocket、XHTTP、gRPC 传输。
- **出站与链式代理**：边缘节点直接通过底层 TCP Socket 转发流量，并支持 ProxyIP、SOCKS5 / HTTP / HTTPS / TURN / SSTP 链式代理中转受限或 Cloudflare 托管站点。
- **可视化管理后台与订阅分发**：内置 `/admin` 配置面板（依赖 Workers KV 持久化）与 `/sub` 动态订阅出口，适配 Clash / Sing-box / Surge / v2rayN / Shadowrocket 等主流客户端。
- **工程化改造**：将上游 3 万行单文件拆分为清晰、规范英文命名的 TypeScript 模块，纯 Bun 原生 API 构建，`noImplicitAny: true` 零告警，压缩后产物仅约 **174 KB**。

> 说明：受 Cloudflare 免费套餐每日 10 万次请求配额限制；出口默认为 Cloudflare 数据中心 IP，如需访问高风控站点可配合自定义 ProxyIP 或链式代理使用。

---

## 快速部署（Cloudflare Pages）

### 准备条件

- 一个 Cloudflare 账号（建议使用独立账号，不要绑定核心生产业务）
- 一个已托管 DNS 到 Cloudflare 的域名（`.pages.dev` 在部分网络环境下可能受限，建议绑定自定义二级域名）

### 部署步骤

#### 1. Fork 本仓库
点击右上角 **Fork** 将本仓库复刻到你的 GitHub 账号下（如需隐藏部署记录，也可在本地克隆后推送至自己的私有仓库）。

#### 2. 创建 KV 命名空间
登录 Cloudflare 控制台，进入 **存储和数据库 → Workers KV → 创建实例**，新建一个命名空间（名称任意，例如 `relay-kv`）。

#### 3. 创建 Pages 项目并连接 GitHub
> ⚠️ **避坑提示**：Cloudflare 控制台默认引导创建 **Workers**（会出现 `Deploy command: npx wrangler deploy` 并报错）。请务必按下面方式进入 **Pages** 入口：

1. 进入 **计算（Workers）→ Workers 和 Pages → 创建应用程序**。
2. **不要点上方默认的 Workers**，将页面**拉到最底部**，点击小字链接 **`Looking to deploy Pages? Get started`（想要部署 Pages？开始使用）**。
3. 选择 **连接到 Git**，选中你 Fork 后的 `cf-relay` 仓库（分支 `main`）。
4. 填写构建配置：
   - **构建命令（Build command）**：`bun run build:min`
   - **构建输出目录（Build output directory）**：`dist`
   - **环境变量（高级）**：先添加 `ADMIN` = 你的后台管理密码
5. 点击 **保存并部署**，等待首次构建完成。

> 如构建环境中 Bun 版本与 `bun.lock` 不匹配，可在构建环境变量中增加 `BUN_VERSION=1.5.0`，或将构建命令改为 `bun run scripts/build.ts --minify`（打包脚本零第三方运行时依赖）。

#### 4. 绑定 KV 并重试部署（必做）
1. 进入刚建好的 Pages 项目 → **设置 → 绑定 → 添加 → KV 命名空间**（确保环境选 **生产 / Production**）：
   - **变量名称**：`KV`（**必须严格大写**）
   - **KV 命名空间**：选择第 2 步创建的命名空间
   - 点击 **保存**。
2. 切到 **部署（Deployments）** 标签页，找到最新一条生产部署，点击右侧 **`...` → 重试部署（Retry deployment）**。

> Pages 的环境变量与 KV 绑定修改后不会即时生效，**必须重试部署**才会注入运行时。

#### 5. 绑定自定义域名并登录后台
1. 进入项目 **自定义域 → 设置自定义域**，填入二级域名（例如 `node.example.com`，不建议直接绑根域名），确认 CNAME 记录生效并等待 TLS 证书变为「有效」。
2. 浏览器访问 `https://node.example.com/admin`，输入 `ADMIN` 密码登录，即可配置优选 IP 与生成客户端订阅链接。

---

## 常用环境变量

完整 14 个环境变量说明见 [.env.example](./.env.example)，常用项如下：

| 变量名 | 必填 | 说明 |
| --- | :---: | --- |
| `ADMIN` | ✅ | 管理后台 `/admin` 登录密码 |
| `KEY` | ❌ | 快速订阅路径密钥，配置后访问 `https://<your-domain>/<KEY>` 可直接获取订阅 |
| `UUID` | ❌ | 固定节点 UUID（标准 UUIDv4；留空则由 `ADMIN` + `KEY` 自动派生） |
| `PROXYIP` | ❌ | 全局自定义反代 IP（多个用逗号分隔，用于中转 Cloudflare 托管站点） |
| `URL` | ❌ | 根路径 `/` 伪装目标站点（留空默认返回内置简体中文 nginx 欢迎页） |
| `OFF_LOG` | ❌ | 设为 `true` 关闭 KV 访问日志写入，节省免费 KV 写入额度 |

---

## 常见问题排查

- **部署时报 `Could not detect a directory containing static files`**：误建成了 Workers 而非 Pages，请删除后按第 3 步从页面底部入口创建 Pages。
- **打开 `/admin` 提示「未绑定 KV 命名空间」**：检查变量名是否严格为大写 `KV`、是否绑定在**生产环境**，并在保存后执行一次 **重试部署**。
- **修改环境变量后未生效**：同样需要在「部署」页对最新生产部署执行 **重试部署**。

---

## 本地开发与目录结构

```bash
bun install          # 安装类型依赖
bun run typecheck    # TypeScript 类型检查（tsc --noEmit）
bun run build        # 编译输出 dist/_worker.js
bun run build:min    # 压缩编译输出 dist/_worker.js（约 174 KB）
bun test             # 运行冒烟与回归测试（需先 build）
bun run check        # 一键执行 typecheck + build + test
```

```text
├── src/
│   ├── index.ts                # Worker 主入口（fetch 路由、后台 API、订阅分发）
│   ├── types.ts / state.ts     # 类型定义、全局常量与集中式运行时状态
│   ├── protocols/              # ws / xhttp / grpc 传输层、协议解析与流转发核心
│   ├── upstream/               # TCP 连接器、SOCKS5/HTTP/HTTPS、TLS、TURN、SSTP
│   ├── utils/                  # 通用工具、KV 配置、订阅热补丁、简体中文伪装页
│   └── tg-proxy/               # Telegram 代理子模块
├── scripts/build.ts            # 纯 Bun 原生 API 打包脚本（输出 dist/_worker.js）
├── tests/worker.test.ts        # 打包产物冒烟与回归测试
├── .env.example                # 完整环境变量参考
├── AGENTS.md                   # 开发守则
├── CHANGELOG.md                # 变更日志（含上游历史）
└── LICENSE                     # GNU General Public License v2.0
```

---

## License & 免责声明

- 本项目遵循 **GNU General Public License v2.0（GPL-2.0）**，完整协议见 [LICENSE](./LICENSE)。基于上游 [cmliu/edgetunnel](https://github.com/cmliu/edgetunnel) 衍生重构并保留原许可证与变更溯源。
- 本项目仅供学习、研究与个人网络测试使用，请遵守所在地区法律法规。

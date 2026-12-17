# 管理面板前端

本目录是 PanAI-FreeVPN 的 React、TypeScript 和 Vite 单页应用。界面使用 MUI，服务端数据由 TanStack Query 管理。静态站点与[管理 API](../panel-api/README.md)通过同一 HTTPS 入口提供服务。

## 运行和构建

在本目录使用与 [bun.lock](bun.lock) 匹配的依赖。首次准备开发环境时运行 `bun install --frozen-lockfile`。已有依赖时可直接执行以下命令。

| 命令 | 用途 |
| --- | --- |
| `bun run dev` | 本地开发，API 需要同源测试服务 |
| `bun test tests/` | 验证多入站汇总、采集不完整和厂商回退提示 |
| `bun run build` | 执行 TypeScript 检查并生成 `dist/` |
| `bun run preview` | 本地预览构建产物 |
| `bun run lint` | 运行 Oxlint |

生产构建使用[私有部署副本](../docs/DEPLOYMENT.md)。本地开发服务器没有生产代理或管理员身份。请使用测试数据，不要在构建变量中填写密钥。

## 路由和数据

[App.tsx](src/App.tsx) 定义页面，浏览器使用 HashRouter。域名后的片段只负责切换页面。

| 页面 | 入口 | 数据示例 |
| --- | --- | --- |
| 仪表板 | `#/` | 服务状态、每日汇总 |
| 设备与连接 | `#/devices` | 在线连接、历史 IP、客户端 |
| 用户管理、订阅治理 | `#/users`、`#/subs` | 名册、订阅拉取、设备绑定 |
| 安全审计 | `#/audit` | 风险、封禁和告警 |
| 网络质量 | `#/quality` | 管理机采样、双路径对比、成功率与推荐线路 |
| 节点 / 加密 | `#/nodes` | 厂商账期、可用流量、服务状态、优惠购买 |
| 每节点配额、内核 / 协议 | `#/quota`、`#/kernel` | 用量、入站、指纹和内核版本 |
| 管理员、设置 | `#/admins`、`#/settings` | 权限、入网策略和部署信息 |

[API 客户端](src/lib/api.ts) 通过 `/api/v2/` 访问管理接口，部署任务使用同源 `/deploy/`。权限以 `/api/v2/admin/me/` 的响应为准。重新登录后应确认此前的查询缓存和页面操作符合新身份。

## 发布验收

检查登录、受控管理、只读报表、空数据和采集失败。节点页需要区分厂商实测、节点估算与无法读取，内核页需要区分同机重复和跨节点共用。发布时核对入口文件和每个静态资源的摘要，按[主备发布检查](../docs/operations/PANEL-RELEASE-CHECKS.md)逐端验证。

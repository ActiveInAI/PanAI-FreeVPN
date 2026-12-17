# PanAI-FreeVPN 架构

## 一次连接经过哪些组件

```text
成员客户端或 Linux 应用
  ├─ 显式代理 → 本机 SOCKS / HTTP
  └─ 系统流量 → 可选 sing-box TUN → 分流
                              ↓
                      Xray 客户端
             ┌────────────────┴────────────────┐
         账号允许的出站                    直连或阻断规则
             ↓
      VLESS + TCP / REALITY
      VLESS + XHTTP / HTTP/3 / TLS
             ↓
       目标节点的 Xray
```

[订阅生成器](../panel-api/panai_subscriptions.py)先调用[节点策略](../panel-api/node_policy.py)决定可发布的节点，再生成分享链接和客户端配置。订阅发布范围和服务器准入分别判断。用户白名单、节点配额和账号启用状态都会影响结果。

[传输配置](../panel-api/panai_transport.py)支持原生 H3 和 Nginx QUIC 前置。REALITY 的 TCP 端口按节点配置。UDP 443 用于 H3 时，TCP 探测成功仍需单独验证 H3。两个入站可以共用同一节点的加密参数，密钥独立性按不同节点判定。

## 管理请求与故障接管

[Go 网关](../control/README.md)负责浏览器会话、通行密钥与日报同步。PostgreSQL 保存通行密钥、日报副本和加密名册投影。业务写入仍受现有主备权限控制。

```text
浏览器 → HTTPS / Nginx
          ├─ /            → panel/dist
          ├─ /healthz     → 入口本机健康检查
          ├─ /api/v2/     → Go 会话网关 → 管理 API
          └─ /deploy/     → 受权限限制的部署任务
                              ↓
                  当前有写入权的面板服务
                     ├─ 账号、订阅、审计与配额
                     ├─ 节点管理通道和 Xray StatsService
                     └─ 厂商用量接口或本地估算
```

| 节点 | 面板角色 | VPN 角色 |
| --- | --- | --- |
| USA-IAD-A1 | 首选写入端 | 转发 |
| USA-LAX-A1 | 备用端，运行 `panai-panel-watch.timer` | 转发 |
| NZL-AKL-A1 | 不承担面板写入 | 转发 |

访问备用入口时，Nginx 可将管理请求转给当前写入端。故障判断同时检查入口本机 API、主备角色和独立控制通道。取得明确的停写证明并核验快照后，备用端才能接管。网络分区、整机失联或不能确认写入权时，系统停止切换。详见[自动接管](operations/PANEL-AUTO-RECOVERY.md)。

## Linux 客户端

| 组件 | 责任 |
| --- | --- |
| [panai_nodes.py](../src/panai_nodes.py) | 从 Xray 的 VLESS 出站和专用入站推导节点。显示名称、备注和显示开关可由用户配置覆盖 |
| [tray.py](../src/tray.py) | 展示实际选路、入口状态及诊断菜单 |
| [xray_routing.py](../src/xray_routing.py) | 区分自动入口、指定出站和必须直连的规则 |
| [vpn-mode.py](../src/vpn-mode.py) | 切换全局代理或国内直连模式，管理 TUN 配置 |
| [vpn-diagnose.py](../src/vpn-diagnose.py) | 诊断本机、节点和 WebRTC 检测入口 |

自动入口使用 SOCKS `10808` 和 HTTP `10809`。核验单条线路时使用该节点的专用入口。诊断时分别检查持久配置、运行时均衡器和真实出口。面板写入端、客户端自动出口及个人订阅的节点顺序可以不同。

[部署说明](DEPLOYMENT.md) · [运行手册](RUNBOOK.md) · [前端](../panel/README.md) · [后端](../panel-api/README.md)

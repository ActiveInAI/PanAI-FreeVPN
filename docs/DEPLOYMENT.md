# 部署与更新

成员接入请看[客户端说明](CLIENT_STRATEGY.md)。本页面向准备私有部署副本、更新 Linux 工具或维护面板的管理员。

## 准备私有副本

1. 使用有权访问本仓库的 Git 工作树，核对 `git status --short` 和 `git rev-parse HEAD`。渲染器调用 `git archive` 读取已提交版本，单独解压源码 ZIP 无法提供 Git 历史。
2. 在仓库外准备仅属主可读写的普通 JSON 文件，将绝对路径赋给 `INVENTORY`。文件不能是符号链接。清单仅包含下表的五个字段。
3. 将 `NEW_PRIVATE_DIR` 指向仓库外尚不存在的目录，父目录应已存在并受保护。不要在共享路径中生成副本。

| 字段 | 含义 |
| --- | --- |
| `lax`、`iad`、`akl` | 对应节点的独立公网 IPv4 地址 |
| `legacy` | 识别旧配置使用的独立地址。它不会新增在役节点 |
| `domain` | 节点域名后缀，不含协议、路径和端口 |

```bash
python3 -IB scripts/render_private_release.py "$INVENTORY" "$NEW_PRIVATE_DIR"
```

生成目录内的 `.private-release.json` 记录提交和渲染后的文件摘要。核对其版本与选定提交一致。整个目录按生产资料保护，切勿复制回源码仓库。

<a id="linux"></a>
## Linux 用户工具

安装前确认当前用户能运行系统 Python 和托盘所需的 GTK 3、Ayatana AppIndicator 绑定。桌面会话使用当前用户身份，避免以 root 安装托盘。

```bash
(cd "$NEW_PRIVATE_DIR" && ./install.sh)
```

| 路径 | 作用 |
| --- | --- |
| `~/.local/share/panai-freevpn/` | 托盘、诊断和切换脚本、本地 WebRTC 页面、节点部署脚本 |
| `~/.local/bin/vpn-mode`、`~/.local/bin/vpn-status` | 查询当前模式和连接情况 |
| `~/.local/share/applications/panai-freevpn-tray.desktop` | 桌面启动入口 |
| `~/.config/autostart/panai-freevpn-tray.desktop` | 首次安装创建，已有自启动偏好保留 |

重新安装会更新程序文件。已存在的 `mode.json` 和 `nodes.json` 保留。安装器不创建系统服务、安装内核或授予特权。

### 验证本机

- Xray 服务读取 `/etc/xray-client/config.json`。自动入口使用 `socks-auto` 和 `http-auto`。TUN 服务使用独立的 sing-box 配置。
- 节点出站使用规范节点码，例如 `USA-IAD-A1`。托盘识别对应的专用 SOCKS 入口 `socks-USA-IAD-A1`，HTTP 入口可选。仅改 [nodes.example.json](../examples/nodes.example.json) 的显示字段不会建立隧道。
- 下面的检查适用于已配置系统服务的机器。诊断结果仅在本地查看，对外分享前脱敏。

```bash
systemctl is-active xray-client
systemctl is-active panai-freevpn-xray-tun
"$HOME/.local/bin/vpn-mode" status
"$HOME/.local/bin/vpn-status"
```

## Xray 与节点

服务端和本机主代理已验证使用 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)。自检中的服务端版本与客户端最低兼容版本 `26.3.27` 分别维护。

- 先确认管理通道与可用的备用线路。逐台备份程序、配置、启动基线与防火墙规则，再校验候选二进制和配置。配置依赖 systemd 凭据时使用节点的离线启动检查。
- 验收时核对进程实际执行文件、两个 VLESS 入站的账号清单、订阅和实际出口。不同传输和不同端口分别验证。
- [新机初始化脚本](../scripts/deploy-reality-node.sh)生成 TCP / REALITY 配置，默认路径为 `/usr/local/etc/xray/config.json`。初始化不能替代现役节点的 H3、证书、管理通道和启动保护。不要在在役节点上执行新机重装。

### 供应商和部署权限

在「节点 / 加密」页查看控制台、客户中心、服务状态和优惠购买。购买入口包含推广参数。厂商用量接口与主机部署分别配置。

| 供应商 | 用量采集 | 新机部署 |
| --- | --- | --- |
| 搬瓦工 | KiwiVM API | 部署驱动支持重装已有实例。执行前确认目标和数据备份 |
| Kuroit | [只读客户 API](operations/PANEL-AUTO-RECOVERY.md#kuroit-客户接口)，异常时可回退到 vnStat 估算 | 操作者准备好主机，部署驱动通过 SSH 安装 |

部署任务使用同源 `/deploy/kiwivm` 和 `/deploy/status/{job_id}`。受控管理限制部署操作。接口名称保留兼容约定，实际任务由服务端按供应商分派。

## Web 面板发布

1. 在私有副本的 `panel/` 目录按 [前端说明](../panel/README.md)构建，核对 `dist/`。API 入口为 [panai-panel-api.py](../panel-api/panai-panel-api.py)。
2. 先确认主备角色、业务状态、部署清单和受保护的写入策略。发现差异先定位来源。旧单机发布工具无法独立完成主备事务。
3. 按[主备发布检查](operations/PANEL-RELEASE-CHECKS.md)先更新停写端，再更新当前写入端。保留独立的代码、部署清单、策略和停写证明备份。
4. 验证入口静态资源、授权身份、节点用量和内核采集。确认唯一写入端和备用端停写证明，检查自动接管监控。回滚代码时保留期间发生的业务写入。

## 可选的独立订阅聚合器

[archi-sub-server.py](../src/archi-sub-server.py) 和 [systemd 模板](../scripts/archi-sub.service)用于独立聚合场景。按[示例](../examples/archi-sub-routes.example.json)在服务器私有目录维护路由映射和订阅内容，使用有效的 TLS 证书。不要把个人链接、二维码、令牌或编码后的订阅文件提交到 Git。

## 发布前检查

在脱敏源码树运行 `bash scripts/scan-secrets.sh --public`，再核对归档文件清单和 SHA-256。测试命令和各自的运行边界见[项目首页](../README.md)和[运行手册](RUNBOOK.md)。

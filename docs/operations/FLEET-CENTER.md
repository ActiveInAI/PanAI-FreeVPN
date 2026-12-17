# 节点与升级中心

在 Linux 管理机的应用菜单中打开「PanAI-FreeVPN 节点与升级中心」。管理员可以登记节点、查看最近核验结果、下载正式版和手动选版更新。该工具管理三台 Linux x86-64 节点上的 Xray。成员使用 [OpenGodAI FreeVPN](https://github.com/opengodai/OpenGodAI-FreeVPN) 自身的更新入口。

## 首次安装

准备管理机已有的 Xray 专用 SOCKS 入口、已验证的 SSH 管理通道、GitHub CLI 和 GTK 3。分别为 AKL、LAX、IAD 配置 SSH 别名 `vpnrepair-akl`、`vpnrepair-lax`、`vpnrepair-iad`。使用[部署清单](../DEPLOYMENT.md)和 SSH 配置的绝对路径，两者权限均为 0600。用当前用户执行以下命令。

```bash
bash scripts/install-fleet-center.sh "$INVENTORY" "$SSH_CONFIG"
"$HOME/.local/share/panai-fleet/center" register
"$HOME/.local/share/panai-fleet/center" check
```

默认解释器为用户目录中的 `.venvs/ai/bin/python`，安装时可通过 `PANAI_PYTHON` 指定。登记会核对节点标识、受保护启动基线、运行程序、VLESS 双入站账号数和真实出口，并保存主机与守卫摘要。身份变化时应先通过可信管理通道核实。

## 每周检查与手动升级

- 用户级 `panai-fleet.timer` 按管理机本地时间每周一 15:00 触发一次检查。错过计划时，持久定时器会在下次激活时补查。
- 检查程序读取 XTLS/Xray-core 正式发布，核对压缩包大小和 SHA-256，仅提取对应的 Linux x86-64 程序。新版本可用时发送本地桌面通知。
- 在中心选择已下载版本，点击「手动更新」并确认。命令行等效入口为 `center upgrade 版本号`。拒绝降级，跳过已运行同一摘要的节点。
- 顺序为 AKL、LAX、IAD。每次先临时切到另一条已验证线路，再上传候选文件。服务启动后检查运行文件、账号、配置和出口。验收失败会停止后续节点并回滚当前节点。已成功的节点保留已验收版本。
- 节点侧在文件替换前设置 240 秒临时回滚定时器。管理通道失联时，先核对目标节点上受保护的事务目录、待定标记、当前二进制与启动基线。事务结果不明时禁止重放。

## 核对与停用

```bash
systemctl --user list-timers panai-fleet.timer
systemctl --user show panai-fleet.service -p Result -p ExecMainStatus
"$HOME/.local/share/panai-fleet/center" status
```

本机状态、下载缓存与事件记录存放在 `~/.local/state/panai-fleet/`。管理员可用 `systemctl --user disable --now panai-fleet.timer` 停止后续定时检查。

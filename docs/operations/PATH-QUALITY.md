# 双路径、质量采集与恢复

## 订阅验收

节点清单中的 `transport` 使用 [H3 描述](../../panel-api/panai_transport.py)。只有经专用入口核对真实出口后才填写 `reality_fallback_port`，由实际可用的公网 TCP 入口决定。两个协议可共用端口号。新增路径复用原账号和已核验的节点公钥参数，不得扩大节点授权范围。

先筛选可发布节点，再为允许的节点生成 TCP 路径。启用 Vision 后，完整配置每 15 秒探测一次。主组优先使用 VLESS + XTLS Vision + REALITY + RAW/TCP，全部不可用时切到直连 XHTTP + TLS 备用组。每组独立按 leastPing 选路，主组恢复后新连接自动回切。两组都不可用时阻断代理请求。CDN 默认关闭。连接中断后，应用可能需要重连。通用订阅由成员自行选择节点，完整配置的客户端需支持 Xray 的路由和观测字段。

## 网络质量

管理机上已登记的三节点须先完成 H3 恢复，确保原生 TCP 备份和当前账号一致。管理机从同一账号的两种传输分别发起独立 HTTPS 探测，临时 Xray 配置仅在内存中使用。Go 采集器将汇总写入 PostgreSQL，Go 管理接口读取 public.path_quality。先在两端 panel 数据库执行 control/quality.sql。报告超过五分钟即标为过期，避免将管理机关机当成节点故障。

- 每两分钟检测两处 HTTPS 目标并核对出口。首字节耗时包括建连及传输时间。
- 统计最近一小时内最多 30 轮，成功率为两次请求和出口核验均通过的轮次比例。波动取相邻成功轮次耗时差绝对值的平均数。
- 仅当前通过的线路参与推荐，Vision 优先于 XHTTP。评分为成功比例乘 1000，减去中位耗时和一半波动值，耗时以毫秒计。同组优势不足 80 分时沿用已有推荐。各地客户端自行探测和选路。
- 日志不写入成员订阅或出口地址。管理机本地目录为 `~/.local/state/panai-fleet/`。

## 保护模式

Linux TUN 同时接管 IPv4 和 IPv6。默认策略要求 DNS 先交给本地解析规则处理，未验证原生 IPv6 出口时拒绝公网 IPv6 转发。内网专用域名仍交给办公网解析。启用 IPv6 转发前，需在具备原生 IPv6 的环境复测代理出口、DNS 和网络切换。只启用显式代理时，操作系统的其他连接不经过 TUN。

## 异机备份

在管理机为 GnuPG 单独准备受保护目录 `~/.local/share/panai-fleet-recovery` 和对应的公钥文件 `recipient.gpg`。私钥必须能完成无人值守解密核验。备份主机损坏时恢复依赖独立保管的密钥副本。

从私有部署副本执行 `bash scripts/install-fleet-monitor.sh "$SSH_CONFIG"` 安装质量采集和每日 03:15 备份定时器，使用与节点中心相同的管理通道。两个定时器依赖管理机的用户级 systemd。升级检查仍在每周一 15:00 执行。

备份脚本核对当前写入端与策略，采集业务记录、订阅、部署清单和受管程序。在源端加密，传到管理机后以只读方式在内存解密、核对每个成员、编译 Python 源文件。归档目录为 `~/.local/state/panai-panel-backups/`。已验证归档保留 7 天，至少两份。缺少验证记录或哈希不符的文件保留待查，不计入两份下限。完整主机重建还依赖独立保管的 SSH 身份、证书和节点配置。

```bash
systemctl --user list-timers panai-quality.timer panai-panel-backup.timer
"$HOME/.local/share/panai-fleet/backup" --verify "$ARCHIVE"
```

验收失败时先核对原归档和日志。业务恢复应在隔离环境核实账号、权限、密钥和系统依赖后，通过受控的主备流程切换。

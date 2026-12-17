# PanAI-FreeVPN

团队 VPN 的管理面板、节点运维工具和 Linux 桌面托盘。管理员在 Web 控制台管理账号、订阅、设备连接与节点用量，成员通过个人订阅接入。数据转发由 Xray-core 承担。

[最新发布与校验文件](https://github.com/ActiveInAI/PanAI-FreeVPN/releases/latest) · [部署](docs/DEPLOYMENT.md) · [架构](docs/ARCHITECTURE.md) · [故障排查](docs/RUNBOOK.md) · [安全说明](SECURITY.md)

## 从哪里开始

| 我要做什么 | 入口 |
| --- | --- |
| 导入个人订阅 | [客户端接入](docs/CLIENT_STRATEGY.md)，向管理员领取自己的订阅链接或二维码 |
| 交付订阅 | 在「订阅治理」打开成员的二维码，选择通用链接或 Xray 完整配置，扫码或复制地址 |
| 登记节点与更新服务端 Xray | [节点与升级中心](docs/operations/FLEET-CENTER.md) · 每周一 15:00 检查和下载，管理员手动选版 |
| 使用 Linux 托盘 | [安装用户工具](docs/DEPLOYMENT.md#linux)，查看出口、切换线路或诊断连接 |
| 开发管理面板 | [前端](panel/README.md) · [Go 会话与通行密钥](control/README.md) · [业务 API](panel-api/README.md) |
| 核对节点流量、账期或购买入口 | 面板 → 节点 / 加密 → 对应供应商卡片 |
| 核对发布、主备角色和恢复条件 | [发布检查](docs/operations/PANEL-RELEASE-CHECKS.md) · [自动接管](docs/operations/PANEL-AUTO-RECOVERY.md) |

## 管理面板

| 页面 | 主要用途 |
| --- | --- |
| 仪表板 | 查看服务状态、流量趋势和汇总报表 |
| 设备与连接 | 分列查看在线 IP、历史 IP 和客户端，展开账号排查连接 |
| 用户管理、订阅治理 | 按权限管理账号、发放或换发订阅，检查订阅访问和绑定记录 |
| 安全审计 | 查看风险记录、告警与来源封禁 |
| 网络质量 | 从管理机分别检查 H3 和 TCP 的实际出口、首字节时间、波动和近期成功率 |
| 节点 / 加密、每节点配额 | 核对用量来源、计量周期、节点状态和账号配额 |
| 内核 / 协议 | 查看实际内核版本、入站和密钥指纹，区分同一节点多入站与跨节点共用 |
| 管理员、设置 | 查看管理权限、入网策略、通知方式和部署信息 |

操作权限由服务端返回。受控管理只开放指定操作。报表只读账号仅可查看汇总流量。管理端登录与成员订阅各用自己的凭据。

## 节点和接管

| 节点 | 区域 | 供应商 | 面板分工 |
| --- | --- | --- | --- |
| `USA-IAD-A1` | 美国 · 阿什本 | Kuroit | 首选写入端 |
| `USA-LAX-A1` | 美国 · 洛杉矶 | 搬瓦工 / KiwiVM | 停写备用，运行自动接管监控 |
| `NZL-AKL-A1` | 新西兰 · 奥克兰 | Kuroit | 转发节点 |

这是部署分工。接管期间以实际写入权和停写证明为准。三台节点均能承载 VPN 流量，客户端自动出口与面板主备角色独立。

- [双路径与恢复检查](docs/operations/PATH-QUALITY.md)说明如何核对每个账号实际获得的线路、质量采集、DNS 保护和异机备份。
- **传输**支持 VLESS over TCP + REALITY 和 XHTTP over HTTP/3 + TLS。选用的入站、端口和加密参数以个人订阅为准。
- **流量**区分厂商 API 与节点估算。Kuroit 按实例核对地址、收发计数和账期，读取失败会显示备用计量来源。配置见 [Kuroit 客户接口](docs/operations/PANEL-AUTO-RECOVERY.md#kuroit-客户接口)。
- **供应商服务**提供控制台、客户中心、服务状态和「优惠购买」。购买入口使用推广链接，实际优惠以厂商结账页为准。
- **自动接管**需要独立控制通道确认原主机已停止写入。整机失联且无法证明停写时，系统保留隔离状态。恢复后按计划切回。

## 安装和开发

本仓库的发布包包含脱敏源码和校验文件。独立的[OpenGodAI FreeVPN 客户端](https://github.com/opengodai/OpenGodAI-FreeVPN)单独发布。成员使用现有客户端时只需导入订阅。

运维人员从 **Git 工作树**生成私有副本。先将 `INVENTORY` 指向仓库外的受保护清单，将 `NEW_PRIVATE_DIR` 设为尚不存在的外部目录。清单字段和系统服务要求见[部署说明](docs/DEPLOYMENT.md)。

```bash
python3 -IB scripts/render_private_release.py "$INVENTORY" "$NEW_PRIVATE_DIR"
(cd "$NEW_PRIVATE_DIR" && ./install.sh)
```

安装器只写当前用户的工具和桌面入口，重装时保留已有模式、节点显示配置和自启动偏好。Xray、TUN 及面板服务分别部署。

| 代码 | 内容 |
| --- | --- |
| [panel/](panel/) · [panel-api/](panel-api/) | React 管理界面、Python API、节点策略和用量采集 |
| [src/](src/) · [bin/](bin/) · [desktop/](desktop/) | Linux 托盘、模式控制、切换与诊断命令 |
| [server/](server/) · [scripts/](scripts/) | 服务配置、证书、故障接管、发布与巡检工具 |
| [examples/](examples/) · [web/](web/) | 脱敏配置示例与本地 WebRTC 检测页 |
| [tests/](tests/) · [panel-api/tests/](panel-api/tests/) | 桌面、运维、API、订阅和故障恢复回归测试 |

## 发布与安全

在干净的源码目录运行 `bash scripts/scan-secrets.sh --public`。私有部署清单、真实订阅、管理员密钥、生产备份和运行日志不得进入 Git 或发布附件。带日期的验收记录和脱敏 HTML 仅反映生成时的状态。

项目采用 [GNU AGPL v3](LICENSE)。第三方组件及其许可见[组件声明](THIRD-PARTY-NOTICES.md)和[上游项目说明](THIRD_PARTY_NOTICES.md)。

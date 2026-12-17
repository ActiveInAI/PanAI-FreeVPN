# 管理面板 API

[panai-panel-api.py](panai-panel-api.py) 是管理服务入口，负责账号、订阅、设备连接、节点用量和异步部署。面板通过 Nginx 访问内部服务，默认内部端口为 `9009`。

## 请求与权限

- 生产入口先验证外层 HTTP Basic 身份。管理 API 另行校验 `Hiddify-API-Key`。凭据通过授权客户端传入，避免写入 URL、命令行或日志。
- 前端请求 `/api/v2/admin/me/`，后端收到 `/admin/me/`。先检查 `can_write`、`write_block`、`manual_only` 和 `manage_readers`。
- 报表只读身份仅能获取自身权限和每日汇总。受控管理对写操作另有限制。服务端对每次请求执行鉴权。
- `/healthz` 检查入口本机的 API。停写备用端可能仍能转发管理请求。排障时分别核对当前写入端、转发路径和身份验证结果。

## 从接口定位实现

| 接口（后端路径） | 模块与用途 |
| --- | --- |
| `/admin/user/`、`/admin/sub_bindings/` | [账号处理](panai-panel-api.py)、[按账号选择节点](node_policy.py)、[订阅生成](panai_subscriptions.py) |
| `/admin/connections/`、`/admin/traffic_daily/` | [连接与汇总](panai_conn.py)，客户端和系统信息受可采集字段限制 |
| `/admin/alert_config/`、`/admin/block_ip/` | [告警](panai_alert.py)、[封禁管理](panai_admin.py) |
| `/nodes/traffic/`、`/admin/node_usage/` | 厂商流量、节点计量和[配额策略](panai_node_quota.py) |
| `/admin/kernel/` | [内核检查](panai_kernel.py)与[传输定义](panai_transport.py) |
| `/deploy/kiwivm`、`/deploy/status/{job_id}` | [部署任务](deploy/deploy_core.py)，读流量与部署主机使用不同权限 |

## 部署和验证

服务目录为 `/opt/panai-panel`，受保护配置位于 `/etc/panai-panel`。Kuroit 只读令牌保存在[供应商专用目录](../docs/operations/PANEL-AUTO-RECOVERY.md#kuroit-客户接口)。名册、审计记录和密钥随生产环境管理。

从仓库根目录运行 `python3 -IB -m unittest discover -s panel-api/tests`。发布前核对[部署清单和写入程序清单](../docs/operations/PANEL-RELEASE-CHECKS.md)，先更新停写端。上线后确认只有一端持有写入权，两个入口都能完成授权读取。

前端由 [panel/](../panel/) 构建。旧看板、独立部署示例及历史接管脚本不能替代当前服务。

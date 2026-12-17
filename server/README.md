# 服务端配置和运维工具

管理服务的实际入口是 [panel-api/panai-panel-api.py](../panel-api/panai-panel-api.py)。前端由 [panel/](../panel/) 构建。本目录提供节点侧服务、配置示例和运维工具，Linux 用户安装器不会安装这些服务。

| 目录 | 用途 |
| --- | --- |
| [standby/](standby/) | 面板恢复定时器、接管条件和历史值守脚本 |
| [h3/](h3/) | Xray 原生 HTTP/3 服务配置及证书刷新单元 |
| [nginx/](nginx/) · [cert/](cert/) · [cert-hooks/](cert-hooks/) | 反向代理、订阅入口、证书验证和分发 |
| [firewall/](firewall/) | 节点防火墙相关文件 |
| [caddy/](caddy/) | 独立入口配置 |

## 两种部署接口

管理面板使用[内置部署模块](../panel-api/deploy/deploy_core.py)。授权请求提交至 `/deploy/kiwivm`，随后通过 `/deploy/status/{job_id}` 读取结果。任务涉及重装或 SSH 安装，申请前要核对机器身份、备份与管理权限。状态不明确时先查原任务。

[deploy-api-handler.py](deploy-api-handler.py) 是独立 FastAPI 参考实现，使用进程内任务表和单独的部署白名单。默认监听地址可能与面板服务冲突。已有面板的机器无需额外启动它。可在测试环境从仓库根目录运行 `python3 -IB server/deploy-api-handler.py --selftest` 验证参考实现。

[部署说明](../docs/DEPLOYMENT.md) · [主备发布验收](../docs/operations/PANEL-RELEASE-CHECKS.md)

# 面板备用端与历史值守脚本

面板由 IAD 首选写入，LAX 在停写状态运行 [panai-panel-watch.timer](panai-panel-watch.timer)。[对应服务](panai-panel-watch.service)调用[事务协调器](../../scripts/panel-ha-transition.py)检查 API 可用性。实际主备身份以当前写入权、进程和停写证明为准。

- 控制通道可用、故障达到持续阈值且原写入端已取得停写证明时，备用端才可导入状态并提供管理服务。
- 主机完全失联或证明不完整时保持隔离。写入端恢复后按计划事务切回。
- 客户端的流量选路和 `quota-failover.py` 与面板 API 的写入权分开管理。

## 历史兼容文件

`panai-monitor.py`、`takeover.sh`、`failback.sh` 和 `panel_guard.sh` 保留旧部署的实现与核对依据。某些主机仍有兼容启动检查。不得根据旧 A1/A2 名称推断当前角色，或直接用旧冷备覆盖活动状态。

[自动接管条件](../../docs/operations/PANEL-AUTO-RECOVERY.md) · [发布和回滚](../../docs/operations/PANEL-RELEASE-CHECKS.md)

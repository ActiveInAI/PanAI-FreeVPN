# A1/A2 值守源码

2026-09-13 从生产读取的四份脚本，未重写或在生产执行。
配置、名册、备份、飞书凭据均不入库。

| 源文件 | 生产位置 |
| --- | --- |
| panai-monitor.py | A2 `/opt/panai-monitor.py` |
| takeover.sh | A2 `/root/a1-standby/takeover.sh` |
| failback.sh | A1 `/root/a1-standby/failback.sh` |
| panel_guard.sh | A1 `/root/a1-standby/panel_guard.sh` |

运行 `python3 scripts/check-ops-drift.py` 比较源码 SHA-256，同时验证值守 cron
仍启用、A2 未接管、四节点实际 nginx 配置无位置入口。该检查也纳入自检 J 层。
它不执行接管、回切、告警发送或服务重启。

这四份脚本是现役逻辑的版本化基线，不是新实现。修改应先离线测试、审核差异，
再逐一部署对应文件；不得因漂移检查失败就直接覆盖生产。

# 09:28集中告警：共同上报通道故障

2026-10-03 09:27–09:29，Spark多项目probe check_rc=0，API HTTP200，
WG握手有效，却push_http=000。Kuma容器无重启，S4网关收到的对应push明显减少。
12项W5监控因90/30窗口在09:28集中DOWN，09:29成功心跳恢复。
业务正常的日志不能与心跳未收到混为一谈；历史缺少发送端curl rc/分段耗时，
尚不能区分DNS/TLS/网关VIP路径的更细故障点。

已部署（HTTPS模式保持）：

- 每次上报记录transport、退出码、HTTP及连接/TLS/总耗时，不输出认证URL。
- 上报失败标记本轮delivery失败，服务不再返回假成功。
- 不对未知结果重发，也不自动切换写入路径；业务probe结果保持真实。

备选SSH loopback模式已实现并隔离测试，但没有启用。该模式一次加密stdin
发送到同一NAS Kuma容器回环API，不把令牌放进参数；未知结果不重放，
认证/host-key失败持久阻止再次认证。跳板仅固定S1及可信公开host pin。
171项完整测试通过；真实生产SSH路径未验证通过，不报已部署。

预检阻碍：Spark直达S4:22超时；Notebook可信host pin核对后，S1跳板拒绝
Spark公钥。S1/S4当前只有Notebook管理公钥，禁止复制Notebook私钥。
受限授权方案在本机 `handoff/PLAN-20261003-kuma-transport-and-iad-demotion.txt`：
S1仅允许转发S4:22、禁止shell；S4强制单一loopback heartbeat helper，禁止普通管理。
涉及新增凭据访问权限，等待用户明确确认，不擅自改authorized_keys或防火墙。

独立面板接管提醒也经只读确认：IAD ACTIVE存在，两端面板active且standalone配置
加载；名册各230条但内容不同，IAD文件更旧。不能直接运行旧failback或回灌。
另提议保留LAX数据、不复制IAD旧数据，备份后仅让IAD独立面板退位；
涉及面板停用/权限变更，须独立确认，未执行。

本轮不重启设备/VPN/业务服务，不恢复已结束的24h观察，不更改监控阈值。
脚本备份：Spark `~/.local/state/vpn-repair-20261001/kuma-push-before-sink-20261003.sh`。
如诊断改动影响采集，仅原子恢复该文件，保持旧目标表/凭据/服务配置。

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

## 12:14重复事件与连接前重试

官网/AI/app经IAD及API经LAX的业务检查成功，但心跳提交curl rc=28、HTTP000，
time_connect和time_appconnect为0，总耗时4.001秒。同期LAX握手项提交在2.806秒
建立连接后成功。后续周期恢复；尚不能区分历史DNS等待与TCP丢包。

现在额外记录time_namelookup、time_pretransfer和num_connects。
仅rc28、HTTP000、TCP/TLS/pretransfer全部为0、num_connects=0时复核一次；
任何已连接/已准备请求、未知指标、TLS或认证错误均不重试，不改变目标/凭据/阈值。
单次仍4秒连接/8秒总截止，不使用curl自动retry，持续失败仍退出非零。
完整172测试通过，含连接前恢复/持续失败/请求已发送/TLS失败边界；
模拟通过不能证明历史网络问题已消失。备份kuma-push-before-connect-retry-20261003.sh。

## 17:18解析未完成事件

官网/app IAD等业务probe成功，但心跳两次均rc28、HTTP000、DNS完成时间0、
TCP/TLS/pretransfer0、num_connects0；安全重试已执行，但两次都在解析未完成时超时。
因此默认入口现在使用--resolve status.in.arch-gpt.com:443:10.200.0.24，
保留URL、SNI、原端口，绕过办公DNS逐请求解析。地址经当前getent和严格HTTPS
只读访问确认（302/verify0）；不更改系统DNS、VPN、权限、监控阈值或服务单元。
显式KUMA_RESOLVE_ENTRY仍优先，自定义KUMA_URL不套用默认地址。
173完整测试通过，覆盖默认入口和自定义地址边界。
备份kuma-push-before-dns-pin-20261003.sh；地址迁移须同步更新配置并重新核验。
该修复移除已捕获的解析依赖，不能证明办公DNS本身或所有网络抖动已根治。

## IAD观察器与剩余边界

IAD wg-s1实时握手8秒前、接收/发送计数存在，不能继续凭旧W1标签判断当前故障。
IAD旧判断允许未来时间的握手通过，SSH失败也不会明确提交DOWN；现纳入与LAX
相同的认证/传输/数据/握手年龄判断，拒绝未来时间，仅网络瞬态复核一次。
175完整测试通过，包含上述IAD负向边界。备份kuma-push-before-iad-observer-20261003.sh。
旧监控标签、完整隧道业务路径验收和独立面板退位仍须分别核对，握手成功不等于业务全通过。

跨Notebook和Spark只读DNS测试均发现192.168.1.1的内部域名TCP AAAA查询超时；
UDP A/AAAA和TCP A当时可响应。Spark TUN日志17:18:07同时记录该内部域名A
查询10秒context deadline exceeded。底层H3C/DNS路径仍待管理员诊断，不重试两次失败查询，
不擅自修改路由器、系统DNS或重启TUN。CRL文档已更新已安装/退休/观察关闭的事实。

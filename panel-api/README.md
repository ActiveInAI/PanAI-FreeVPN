# panel-api — PanAI-FreeVPN 面板后端(:9009,直管本机 raw xray)

替代 Hiddify 的自研后端。零第三方依赖(标准库 http.server),部署在节点本地,
直接读写本机 xray 配置;nginx 把 `/api/v2/` 剥到 `/`。鉴权:请求头
`Hiddify-API-Key` == `admin_key`(登录链接里的 admin uuid 段)。

## 模块
| 文件 | 作用 |
|---|---|
| `panai-panel-api.py` | HTTP 主程序:用户 CRUD、订阅、节点、`server_status`;挂载下列三模块 |
| `panai_conn.py` | 连接画像采集器(后台线程):实时在线 IP(`statsonlineiplist`)+ 历史 IP(xray access.log + nginx 订阅日志)+ 客户端/系统(UA)+ GeoIP(ip-api,含经纬度);`GET /admin/connections/`、`/admin/traffic_report/` |
| `panai_admin.py` | 管理动作:nftables 拉黑/解封(全节点、抗重启)、每 IP 流量内核计量(动态计数集)、每账号最大并发 IP 自动封、踢下线;`POST /admin/{block_ip,unblock_ip,kick/<uuid>}` |
| `panai_alert.py` | 异常告警:多国IP/超阈值/新IP/不可能旅行(经纬度算时速)/自动封;分级(高危@人)+ 冷却去重 + 多路由(飞书 App / 企业微信 webhook);`GET/POST /admin/alert_config/`、`POST /admin/alert_test/` |
| `dashboard/conn.html` | 独立「连接画像」看板(每 IP:归属地/ISP/客户端+版本/系统/流量/拉黑;账号级踢下线/禁用/最大IP;流量报表;告警面板与设置) |
| `dashboard/index-inject.html` | 注入到 Hiddify dist `index.html` 的脚本(浮动「连接IP详情」入口 + 用户管理表每行「拉黑在线IP」) |
| `node-scripts/` | 节点侧脚本(用户增删 `panai-node-user`、开启 stats API 等) |

## 配置(`/etc/panai-panel/config.json`)
`admin_key` / `nodes[]`(code/address/local/…) / `sub_*` / `xray_*` /
`alerts`{`feishu`{app_id,app_secret,chat_id,base},`wecom_webhook`,`routes`,阈值…}。
运行态存储(同目录):`roster.json`、`conn-history.json`、`geo-cache.json`、
`ip-blocklist.json`、`ip-traffic{,-total,-daily,-last}.json`、`alert-{log,state,settings}.json`。

## 部署
拷到节点 `/opt/panai-panel/`,`dashboard/*` 落到 nginx dist(`/opt/panai-panel/dist/`),
`systemctl restart panai-panel-api`。开机自建 nftables 表 `inet panai_gate` 并重灌黑名单(自愈)。

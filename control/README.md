# Go 会话入口与 PostgreSQL

浏览器首次加载时清除旧的 panai.panel.config，不会读取和自动提交旧密钥。原有 Nginx 入口认证仍然生效。管理员使用密钥登录后，可在「设置 → 通行密钥」登记或移除。登记和移除需重新输入管理员密钥。每个账号在当前主节点只登记一把通行密钥。节点切换后可使用管理员密钥重新登录。注销会撤销当前会话，重启网关会撤销内存中的全部会话。

## 运行边界

- Go 1.26 构建根目录网关和 cmd/roster。网关只监听本机 9010。现有 Nginx 在载入角色配置后引入 session-map.conf，两处 proxy_pass 使用 $panai_session_upstream，保留既有前缀、来源校验、证书验证与主备转发。9009 只接受本机请求。单独更新前端会导致登录不可用。
- panai-session.service 使用独立账户。受保护的 /etc/panai-session.env 提供 PANEL_ORIGIN（精确 HTTPS 源）和 PANEL_SHADOW=1。浏览器仅在登录与通行密钥管理时提交管理员密钥。业务请求使用 8 小时 HttpOnly、Secure、SameSite=Strict Cookie。会话在服务端内存中，不依赖 Redis。自动化仍可直接提交 API 密钥。
- PostgreSQL 只开放本地 Unix 套接字，使用 peer 认证。postgres 管理 panai_shadow 数据库和表。panai_shadow、panai_roster 是独立的系统账户与同名数据库角色，无建库、建角色及超级用户权限。撤销 PUBLIC 的数据库连接权限并给两者分别授权 CONNECT。由库管理员运行 shadow.sql、passkeys.sql 和 roster.sql。
- 通行密钥公钥和加密封装的兼容凭据保存在本机 PostgreSQL。浏览器和数据库均不持有认证器私钥。服务器上的 /etc/panai-session.wrap 和 /etc/panai-roster.wrap 是不同的 32 字节随机密钥，由 systemd LoadCredential 传入。密钥文件归 root、权限 0600，单独保护，禁止覆盖或随数据库导出。丢失会使对应密文无法恢复。撤销管理员密钥后原通行密钥不能继续访问管理 API。
- 日报在成功读取 /admin/traffic_daily/ 时异步同步，延迟或故障不应改变原响应。名册定时器每五分钟读取本机受保护的名册快照，按账号建立索引并加密完整元数据，事务内逐项核验。停写端只做本地副本核验。账号、订阅及配额仍沿用原写入链路。LAX 的本地投影与专用流复制副本是两个实例。只有后者接收 IAD 的 WAL，切勿以本地投影判断能否接管。

## 验收与回滚

在本目录执行 `go mod verify`、`go vet ./...` 和 `go test -race ./...`。回环测试需要 Xray，使用随机测试身份和本机 TLS 目标，分别核对普通 REALITY 和 Vision。虚拟通行密钥和数据库往返测试需要隔离 PostgreSQL、Chrome、Node 及 PANEL_TEST_DIST。测试套接字目录名为 pgsock，使用独立的 postgres 测试库及上述表结构，不得连接生产。

恢复演练使用独立数据库。名册导入 panai_roster_drill 后，在相同的 LoadCredential 与用户权限下执行 `panai-roster verify-restore`，核对每条明文、索引和摘要。不得用演练库回写线上。切换业务主写前，必须证明名册、订阅、月度额度和写入代次能在停写、接管及回切过程中保持一致。

回滚时先恢复受保护备份中的旧入口 HTML 并保留旧哈希资源，再恢复原 Nginx 路由、校验和重载。核对一个活动写入端以及原停写证明。停用新定时任务或服务时同步核对调度清单。保留数据库、包装密钥及操作证据。代码回滚不回退用户数据。

## 管理机加密备份

在 control 目录构建 `go build -trimpath -o ~/.local/share/panai-fleet/pgbackup ./cmd/pgbackup`。管理机沿用已有备份接收公钥和受保护的 SSH 配置。每日面板备份成功后，用户服务以 ExecStartPost 调用 pgbackup，参数为 `--ssh-config` 和该配置的绝对路径。两台节点各自通过 pg_dump 生成自定义格式数据流，管理机只落盘加密文件。数据库备份独立存放在 ~/.local/state/panai-postgres-backups/，不包含系统账户、数据库角色定义或服务器包装密钥。

写入后读回密文，在内存中解密、核对三张表的归档目录并用 pg_restore 完整读取数据流。每台按最近七天且至少两份可读备份保留。无法通过哈希、解密或读取验证的备份不自动删除。此项检查不能代替隔离恢复演练。

## 专用复制通道与备份选源

IAD 的 PostgreSQL 16 主实例通过 wg-db 向 LAX 的独立物理只读实例发送 WAL。LAX 保留本机原有 main 实例。后者的数据库角色与数据仍独立。复制节点使用独立的 WireGuard 密钥和 TLS 客户端证书，主端只允许专用地址使用 panai_stream 进行物理复制。禁止转发和通过复制入口访问业务库。SSH 管理通道不承载持续复制。

- 先验证 WireGuard 握手、默认路由和防火墙，再检查 pg_stat_replication、pg_stat_ssl、pg_stat_wal_receiver 和 pg_replication_slots。预期发送端为 streaming，TLS 1.3，槽 panai_lax_20 为 active。接收端处于恢复状态且未暂停回放。
- panai-pg-replica.service 单独管理 LAX 只读实例。该实例仅通过专用 Unix 套接字访问。start.conf 设为 disabled，避免系统 PostgreSQL 集群生成器重复启动。不要通过 pg_ctlcluster 接管这个副本。
- 管理机备份先核对当前写入端和停写证明是否存在，再校验集群标识、复制连接和回放位置。副本回放位置达到源端本次采样的刷盘位置后，IAD 的备份从只读实例读取。预检未通过时直接从原实例读取。导出开始后如遇错误，本次任务失败，保留已有备份。LAX 原有 main 实例仍独立备份。
- 复制为异步模式。复制槽保留 WAL 上限为 1 GiB，长时间中断后需要检查 wal_status 和可用 WAL，缺失时重新构建副本并验证。证书与密钥保存在各自主机，定期检查证书有效期。通行密钥和名册的包装密钥不随 WAL 复制。
- 回滚备份选源时，恢复管理机升级前的 pgbackup 程序并重新核验两份导出。若要退役通道，先停止副本并确认复制槽不再活动，再处理数据库监听和访问规则，最后处理专用网络和主备调度校验。不得用恢复演练数据覆盖业务库。

复制验证不等同于提升备库。业务切换还需核对主写隔离、密钥可用性、账号与订阅写入、配额、故障回切和同步代次。

## Vision 主线与 XHTTP 备用

面板「网络质量 → 主备线路」显示备用线路 CDN 开关。默认关闭，XHTTP 使用直连 TLS。未配置受信任的 CDN 控制器时禁止开启。网关只接受同源的可写超级管理员请求，按版本检查后提交变更。控制器契约使用本机 /run/panai-cdn/control.sock，每连接一条 JSON 请求。读取发送 null，修改发送 enabled 与 revision。控制器负责核验域名、证书、回源和订阅发布，只有发布成功后才能返回新版本的 enabled、verified 和 revision。此发行版未接入外部 CDN。

Go 工具 cmd/transport 从已核验的两份 VLESS 账号清单派生独立 Vision 入站。旧 REALITY 和 XHTTP 入口继续保留。只有 Vision 入站设置 xtls-rprx-vision，公开 RAW 连接不信任 PROXY 头。上线前必须同步更新账号启停、用量限制、流量计量、持久化与启动校验。数据库专用防火墙表独立核验，不能随 VPN 规则一起覆盖。

完整配置使用两组 leastPing。主组只选 Vision。主组不可用时，loopback 将流量送入第二组，只选 XHTTP。两组均不可用时阻断代理请求。每 15 秒探测一次，恢复后新连接优先使用 Vision，既有连接可能需要重连。原有直连分流保留。通用链接列表不支持这种自动切换。

新配置开关为受保护的 /etc/panai-panel/vision-ports.json，内容按已验证的节点代码指定 Vision 端口。未登记的节点不能自动加入。profile 子命令从标准输入接收 source 和 ports，batch 从标准输入接收端口映射并在新目录生成候选文件。发布时保留原始订阅 URL 和回滚副本，不允许未验证的节点进入生产订阅。

## Go 运维程序

- cmd/quality 每两分钟从现有本机 Xray 的已登记账号构造临时检测配置。Vision 和 XHTTP 各自检测两个 HTTPS 目标，只有两者成功且出口地址符合登记才通过。聚合结果写入两端 public.path_quality。管理接口从 PostgreSQL 读取并验证六条线路、时间戳及推荐类型。
- cmd/panelbackup 在两端以 /usr/local/libexec/panai-panelbackup 安装，文件归 root、权限 0700。管理机只从唯一活动写入端获取加密流。启动时核对停写标识、任务调度摘要、配置、受管源码、程序清单和本机 API 健康。新归档兼容原有 GPG 格式，同时包含 Vision 端口策略。恢复核验对尚存的 Python 文件仍使用隔离编译器，仅做语法检查。
- cmd/fleetcheck 在三台节点以 /usr/local/libexec/panai-fleetcheck 安装，文件归 root、权限 0700。管理机以 probe 核对节点与出口，以 check 额外检查并下载正式版。保留每周一 15:00 的原定时器。该程序没有升级入口，版本变更仍需管理员选定。节点上的既有启动校验器、桌面窗口和手动升级事务仍使用原有实现。

先核对主机、程序摘要、系统服务和回滚文件，再在管理机运行安装脚本。管理机与节点的架构必须匹配。恢复文件备份与数据库备份时分别验收。不得把只读检查成功当成升级或回滚成功。

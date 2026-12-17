<!--
SPDX-License-Identifier: AGPL-3.0-or-later
PanAI-FreeVPN — 运行手册
Copyright (C) 2021 PanAI
-->

# 运行手册

先按故障范围分诊。VLESS 可经 TCP / REALITY 或 XHTTP / HTTP/3 / TLS 接入。H3 有原生 Xray 与 Nginx 前置两种部署。先确认该节点实际的监听端口和入口进程，再判断影响。订阅、面板与 VPN 出口分别验证。

## 0. 先确认目标和权限

在受保护的私有副本中执行检查。使用 Git 仓库里的示例地址无法核实生产状态。先确认独立管理通道、当前写入端和本机选路，避免重启承载管理会话的线路。

- 在面板查看「内核 / 协议」和「节点 / 加密」。从客户端分别核对自动入口和节点专用入口的实际出口。
- `python3 -IB scripts/selftest.py --help` 列出分层检查。检查前确认脚本中的主机、角色、密钥和策略与目标环境一致。使用 `--only` 按需选层。
- `scripts/selftest.py`、报表和运维文档生成默认从首选写入端读取数据。计划切换后先核实角色，再设置 `PANAI_PANEL_NODE=USA-LAX-A1`。停写副本不能用作当前名册。
- 在已构建前端的私有副本中执行 `python3 -IB scripts/check-ops-drift.py`，同时比对两个面板的受管文件与写入角色，并检查备用定时器。
- 全量检查包含热切换、备份演练和 ACME 挑战验证。快速模式会跳过部分项目，仍需确认所选项目的副作用。不要公开原始输出。

---

## 1. 同事说"连不上/取不到订阅"

先分清是**连接**断了还是**订阅**取不到，这是两套完全不同的东西。

```bash
python3 -IB scripts/selftest.py --only C,B
```

- `C 节点健康` 里目标入站不在监听、xray 非 active → 是连接问题，看第 2 节
- `B 订阅` 失败、或 nginx 非 active → 是订阅问题，看第 3 节
- 两个都正常 → 大概率是那位同事本地的网络或客户端，问清他所在网络与客户端版本

---

## 2. 某个节点的 xray 挂了

xray 单元已配 `Restart=on-failure`，正常情况下会自愈。若持续挂：

```bash
ssh root@<节点> 'systemctl status xray --no-pager | head -20'
ssh root@<节点> 'journalctl -u xray -n 50 --no-pager | grep -iE "error|fail"'
# 对带 systemd 凭据的配置，运行节点专用的离线启动检查。
```

配置校验不过就不要重启——重启只会让它以坏配置反复起停。先修配置再起。

单台故障时，检查该账号订阅允许的其余节点，并确认客户端已经成功建立新连接。

---

## 3. 订阅取不到（nginx）

```bash
ssh root@<节点> 'systemctl status nginx --no-pager | head -10'
ssh root@<节点> 'nginx -t'
```

nginx 已配 `Restart=on-failure`（实测 SIGKILL 后 2 秒自愈）。若起不来，最常见两种：

**端口被占。** 官方 nginx 包会新装 `conf.d/default.conf`（`listen 80` 欢迎页）。
若该机的 :80 归别的服务（例如容器的 docker-proxy），nginx 会整体 bind 失败、
连 2096 一起起不来：

```bash
ss -ltnp | grep ':80 '                       # 看谁占着
mv /etc/nginx/conf.d/default.conf /root/     # 移走欢迎页
nginx -t && systemctl start nginx
```

**vhost 不在 include 路径里。** 官方包的 `nginx.conf` 只 include `conf.d/*.conf`，
不 include Ubuntu 风格的 `sites-enabled/`。从发行版包迁到官方包时，
`sites-enabled/` 下的站点会被静默忽略：

```bash
grep -n include /etc/nginx/nginx.conf
cp /etc/nginx/sites-available/<站点> /etc/nginx/conf.d/<站点>.conf
```

---

## 4. 证书快到期 / 续期失败

**这是唯一一个"没人报警但会全员受影响"的定时炸弹**，历史上真的断过 32 天没人发现。

```bash
python3 -IB scripts/selftest.py --only L
```

L 层会验四件事：各节点是否同一张证书、剩余有效期是否 >21 天、
**ACME 挑战各节点是否都能应答**、续期方式与分发钩子是否就位。

> 只跑 `certbot renew --dry-run` 不够。订阅域名可能解析到多个入口，
> Let's Encrypt 只随机挑一台验证——dry-run 通过可能只是恰好挑中了
> 本来就能应答的那台。必须逐台验。

手工复核：

```bash
ssh root@<证书机> 'certbot renew --dry-run'
ssh root@<证书机> 'certbot certificates'
```

失败通常是某台 :80 取不到挑战文件。各节点的 `:80` 只放行
`/.well-known/acme-challenge/`（反代到证书机），其余一律 404 —— 见
`server/nginx/` 与 `server/caddy/`。

**验证时务必从节点内部用 `--resolve` 打。** 从办公机 curl 会经 HTTP 代理，
代理用绝对 URI 重发请求，按 Host 匹配站点的服务（Caddy）因此不匹配、返回空 200，
看起来像那台坏了——其实是探针坏了。

续期后的分发见 `server/cert/README.md`：能直连的节点由 deploy 钩子推，
登录不过去的那台自己每日拉。

---

## 5. 磁盘要满了

```bash
python3 -IB scripts/selftest.py --only N        # 含磁盘水位与日志体量
ssh root@<节点> 'du -sh /var/log/xray/ /var/log/nginx/'
```

xray 访问日志已配轮转（`/etc/logrotate.d/panai-xray`，daily / 保留 14 份 / 压缩 /
超 200M 提前轮转）。若日志仍在无界增长，先确认规则存在且能跑：

```bash
ssh root@<节点> 'logrotate -d /etc/logrotate.d/panai-xray'   # 只演算不执行
ssh root@<节点> 'logrotate -f /etc/logrotate.d/panai-xray'   # 立即轮转
```

用的是 `copytruncate`：xray 不保证收到信号后重新打开日志文件，
copytruncate 保持同一个 inode，不需要 xray 配合。轮转后确认它还在写：

```bash
ssh root@<节点> 'stat -c%s /var/log/xray/access.log; sleep 8; stat -c%s /var/log/xray/access.log'
```

两次数字应当增长。面板按字节偏移增量读这个文件，截断后会从 0 重读——
轮转时文件近乎空，代价极小，不需要干预。

---

## 6. 面板打不开或很慢

- 入口返回 401 时，分别检查 Nginx 外层认证与应用身份。使用已登录的面板核对 `/api/v2/admin/me/`。
- `/healthz` 只检查入口本机。备用端停写时该路径可能返回 502，管理请求仍可由其转发。分别验证两个入口的认证请求和写入端本机健康。
- 核心接口较慢时，区分本机响应、逐节点 SSH 采集和厂商返回时间。查询超时要保留缺失状态，不能将未知用量填为零。
- Kuroit 出现估算标识时，检查客户令牌、实例匹配、当前账期及套餐来源。不要将流量查询失败直接判作转发服务故障。

---

## 7. 某个账号被限速或封号了

处置分级（2026-09-07 起）：

| 行为 | 处置 | 通报 |
|---|---|---|
| 二次代理（职能号） | **封号** —— 各节点准入一并移除 | 私发 + AIGC部门组群 + 主群，正文带解封步骤 |
| 并发 IP 超过 5（职能号） | **封号** —— 不再封 IP | 同上 |
| 单节点用量 ≥ 10 GB | 只在那一台降速 **1 MB/s**，换节点继续满速 | 面板可见 |
| 全节点合计 ≥ 300 GB | 各节点一起降速 **10 KB/s** | 面板可见 |
| 账号到期 | 各节点一起降速（不停用） | 面板可见 |
| **非深圳电信网络登录** | **只飞书提示，不处置** —— 所有账号允许全球网络登录 | 私发负责人 |
| **不限制组 / 独任岗** | **永不自动封号**（面板中央守卫拦截）；并发不限 | — |

两条容易搞混的边界：

- **降速不是断网。** 上表只有前两行会让人连不上，其余都留着连接。
- **登录地点不再是处置理由。** 出境、异地、非电信一律只提示。
  想恢复处置得显式把 `network_watch.action` 改成 `throttle` 或 `kick` ——
  代码里不再有"某类违规写死限速"的分支。

总额度 300 GB 是**常量**，加减节点都不变；单节点 10 GB 只是降速阈值，不是额度切分。

排查：

```bash
python3 -IB scripts/selftest.py --only H,K     # 判据 + 处置设施是否一致
```

`K 处置设施` 会核对面板的限速名单与各节点的 nftables 集合是否一致。
不一致说明下发链路断了，不是判据的问题。

解除限速在面板操作；封号的解除步骤写在告警正文里，不必回来查文档。
限速名单按 IP 带**节点作用域**：某 IP 只在它超额的那几台被限，
所以「某台节点的限速集合是空的」往往是正常的，不要拿全量名单去比每一台。

---

## 8. 例行检查

| 范围 | 验收内容 |
| --- | --- |
| 面板 | 页面可载入，认证请求成功，报表权限符合预期 |
| 高可用 | 实际写入端唯一，备用停写可证明，值守定时器最近执行成功 |
| 节点 | 内核版本、两类入站、账号清单、证书有效期、实际出口 |
| 计量 | 计数器、用量来源、厂商账期、未匹配项和缺失采样 |

## 9. 发布和回滚

先检查 Git 提交和渲染清单，再比较主备两端文件、写入策略、调度器和业务状态。发现来源不明的差异时保留现场，禁止直接用新摘要覆盖。旧单节点发布器依赖历史值守排程，不能独立完成双机发布。

按 [主备发布检查](operations/PANEL-RELEASE-CHECKS.md) 先处理备用端。备份上一版代码、部署清单、写入策略和停写证明。回滚程序文件时保护发布期间的新业务数据。

## 10. 首选面板不可用

IAD 是首选写入端。LAX 上的 `panai-panel-watch.timer` 定期检查首选 API。观察异常后，只有独立控制通道可用且事务能确认原写入端停写时，才允许自动接管。

- 检查 LAX 的定时器、最近服务结果和受保护的 `recovery-watch.json`。
- 遇到 `attempt_pending` 或 `requires_reconciliation`，先核对事务号、双方进程、监听、租约、快照和导入回执。不要重放原事务或手工移除标记。
- 整机或管理通道失联无法证明停写时，保留隔离并恢复独立控制通道。不要用旧冷备覆盖最新业务状态。
- IAD 恢复后使用新的计划事务切回。按[自动接管条件](operations/PANEL-AUTO-RECOVERY.md)复核角色、状态和认证接口，确认 VPN 路径保持可用。

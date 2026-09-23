<!--
SPDX-License-Identifier: AGPL-3.0-or-later
PanAI-FreeVPN — 运行手册
Copyright (C) 2021 PanAI
-->

# 运行手册

按"会真的把人叫起来的故障"组织，不按模块组织。每条给：症状 → 怎么判 → 怎么处置 → 怎么确认好了。

先记住一条边界，它决定故障的紧急程度：

**VPN 流量走 443、由 xray 承载；nginx 只服务订阅（2096）与面板（8443）。**
nginx 挂掉不影响任何人正在用的连接，只影响取订阅和开面板。判断"要不要现在起床"先看这个。

---

## 0. 一条命令看全局

> 本手册里的命令一律写**绝对路径**,在任何目录下复制即可执行。
> 用相对路径的话,从家目录粘过去只会得到 `No such file or directory` ——
> 一份给出跑不通命令的手册,比没有手册更糟。

```bash
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py            # 全量，约 10 分钟
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --quick    # 跳过耗时项
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only L,M,N   # 只看证书 / 性能 / 运维基线
```

只读，不改配置、不重启服务。唯一例外是 F 层的热切换往返（`--quick` 会跳过）。

退出码 0 = 全部通过；非 0 = 有 FAIL，末尾会逐条列出。

---

## 1. 同事说"连不上/取不到订阅"

先分清是**连接**断了还是**订阅**取不到，这是两套完全不同的东西。

```bash
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only C,B
```

- `C 节点健康` 里 443 不在听、xray 非 active → 是连接问题，看第 2 节
- `B 订阅` 失败、或 nginx 非 active → 是订阅问题，看第 3 节
- 两个都正常 → 大概率是那位同事本地的网络或客户端，问清他所在网络与客户端版本

---

## 2. 某个节点的 xray 挂了

xray 单元已配 `Restart=on-failure`，正常情况下会自愈。若持续挂：

```bash
ssh root@<节点> 'systemctl status xray --no-pager | head -20'
ssh root@<节点> 'journalctl -u xray -n 50 --no-pager | grep -iE "error|fail"'
ssh root@<节点> '/usr/local/bin/xray -test -config /usr/local/etc/xray/config.json'
```

配置校验不过就不要重启——重启只会让它以坏配置反复起停。先修配置再起。

订阅域名轮询解析到全部节点，单台故障时客户端会落到其它节点，**不必半夜抢修**，
但要确认其余三台确实健在（`--only C`）。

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
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only L
```

L 层会验四件事：各节点是否同一张证书、剩余有效期是否 >21 天、
**ACME 挑战各节点是否都能应答**、续期方式与分发钩子是否就位。

> 只跑 `certbot renew --dry-run` 不够。订阅域名轮询解析到四个 IP，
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
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only N        # 含磁盘水位与日志体量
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

```bash
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only I,M
```

`M 性能预算` 给出耗时上限。历史故障：`/admin/user/` 曾经 400 秒不返回，
根因是在线信息被每用户一次 SSH 地取、且缓存 TTL 比一次计算还短，
同一次请求内反复重算。现在冷 5 秒 / 热 0.1 秒。

若又变慢，先看是不是同一类问题：

```bash
ssh root@<面板机> 'ps -eo pid,etime,cmd | grep "[s]sh .*root@" | head'
```

若看到**大量并发 SSH、且同一个 uuid 出现多次**，就是在线信息又被逐个取了。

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
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only H,K     # 判据 + 处置设施是否一致
```

`K 处置设施` 会核对面板的限速名单与各节点的 nftables 集合是否一致。
不一致说明下发链路断了，不是判据的问题。

解除限速在面板操作；封号的解除步骤写在告警正文里，不必回来查文档。
限速名单按 IP 带**节点作用域**：某 IP 只在它超额的那几台被限，
所以「某台节点的限速集合是空的」往往是正常的，不要拿全量名单去比每一台。

---

## 8. 例行检查

| 周期 | 做什么 |
|---|---|
| 每周 | `python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py`，看有无 FAIL |
| 每月 | `--only L` 确认证书链路；抽查一次行为报表 |
| 变更后 | 改过节点/面板/nginx/证书，必须跑一次全量自检 |
| 公开仓库前 | `bash ~/dev/PanAI-FreeVPN/scripts/scan-secrets.sh ~/dev/PanAI-FreeVPN --public` |

---

## 9. 改动生产时的两条纪律

**一、判据不能靠"看起来没事"。**
`nginx -t | grep -q "syntax is ok"` 在 `set -o pipefail` 下会因为 grep 提前
关闭管道、nginx 收到 SIGPIPE 而被判成失败——配置明明是好的，却触发了回滚，
把一台节点的 nginx 弄停了。任何"产生大量输出的命令 | grep -q"都有这个隐患，
先把输出收进变量再判断。

**二、结果自相矛盾时，先怀疑测量。**
这一轮有三次"故障"其实是探针错了：经 HTTP 代理导致 Caddy 收到错的 Host、
`stat` 不跟随软链接把 600 的私钥报成 777、`timedatectl --value` 的字段顺序
被按位置取错。都是先怀疑了系统、后来发现是自己的判据。

**三、面板部署必须经过源码漂移门禁。**

统一工具 `scripts/deploy-panel.py` 管理 A1 `/opt/panai-panel` 的后端 Python
和 `dist/` 前端文件。2026-09-13 已建立一致基线，29 个文件均与生产相同。

```bash
# 先构建前端，再只读比对；存在生产热修或不一致时返回非零
cd ~/dev/PanAI-FreeVPN/panel
bun run build
cd ..
python3 scripts/deploy-panel.py
# 源码已提交、差异已审查后部署
python3 scripts/deploy-panel.py --apply
```

部署会验证上次记录的 SHA-256、拒绝未知生产漂移、先编译 Python、保存独立
恢复副本，再更新文件。后端变更只重启 `panai-panel-api`，健康检查失败会恢复
原文件并再次验证健康。前端单独变更不重启服务，旧哈希资源保留供已打开的页面使用。
内容未变化时不写业务文件、不暂停值守、不重启任何服务。

确有变更时，工具自动暂停 A2 唯一值守 cron，并在结束时原样恢复；若 cron
被其他人同时修改，会拒绝覆盖并报告恢复副本路径。Xray、nginx、名册、配置和
客户准入不在部署目标内。部署失败不自动重试，先确认状态。

初次安装基线使用 `--initialize`，只允许本地与生产逐字节相同，不能用来
认可未知差异。不要删除基线来绕过漂移检查。

位置入口已在 2026-09-13 从各节点撤除。第三节点的旧 `.bak-locfix-*` 曾与
现役文件指向同一个软链接目标，不能当恢复副本。此次独立恢复副本在每台的
`/root/panai-loc-rollback-20260913-codex/`。后续检查用
`python3 scripts/check-ops-drift.py`，不要恢复旧备份重开入口。
公网与实际 VPN 出口回归运行 `python3 scripts/verify-loc-rollback.py`；它固定使用
指定测试账号，不允许随机取真实客户订阅做探针。

---

## 10. A1 挂了 / 收到「双主风险」告警（A2 值守与回切）
> **2026-09-17:USA-LAX-A2 不再续订,以下这套 A1 双主值守随它一起消失。**
> 本节步骤指向的 `104.194.83.102` 已不可达,暂不要照做。
> 目前 **A1 没有热备**:面板机挂掉只能靠冷备(每小时打包到 NZL)人工重建。
> 要恢复热备,需在某台现役节点上重新部署 `server/standby/`,
> 并同步改 `scripts/deploy-panel.py` 的 `MONITOR_HOST`。


现役四份源码已纳入 `server/standby/`，路径映射见该目录 README。
自检 J 层现在比较源码摘要、检查 cron 与接管状态；检查不会执行接管或发送告警。

这一节 2026-09-07 之前只活在生成好的 HTML 里、不在本文件中，
于是**每次重跑文档生成器都会把它抹掉**。现在它在源头，不会再丢。

**机制。** A2 上 cron 每 5 分钟跑 `/opt/panai-monitor.py`：

- 探 A1 面板 `https://93.179.112.188:8443/healthz`（免认证 200）；
- 兜底探 `tcp/443`。

注意 `tcp/443` 兜底从 A2 出发**必然失败** —— A1 的 `panai_gate` 防火墙
`@node4` 集合按治理决令禁止节点间 443 互访（防反向通道，勿改）。
**LAX 例外（2026-09-23）**：LAX 托管 arch-gpt.com 官网与 REALITY 同在 443，兄弟节点出口的
用户访问官网时来源就是兄弟 IP。LAX 的 `node_in` 不再丢兄弟 443（面板 `web_host: true` 节点由
`firewall_pass` 删除该规则），改由 `/etc/nginx/stream.d/archgpt-sni.conf` 按"来源:SNI"执行同一策略：
兄弟/自身来源只有 SNI 为 arch-gpt.com/www 才进网站，其余（含 REALITY 伪装）进黑洞 upstream。
其余三台不变。
所以 `/healthz` 是唯一有效探针，nginx 配置里这个 location 千万别删，删了必误判死。

`/healthz` 由 **nginx** 提供，不是面板后端。因此
**重启 `panai-panel-api` 不会触发接管** —— 施工时该担心的是 nginx，不是面板。

单轮三连败 → 自动跑 `takeover.sh`（用冷备起 A2 面板 + 置 ACTIVE 标记 + 飞书红警）；
A1 恢复但 ACTIVE 仍在 → 每 5 分钟黄警提醒人工回切（设计上不自动压制）。

冷备由 A1 的 cron **每小时**打包推到 A2（`5 * * * * backup_a1.py`），A2 保留 48 份。
也就是说一次接管最坏丢一小时的名册变更。

**A1 面板有启动守卫**：`panai-panel-api.service.d/guard.conf` 的 `ExecStartPre`
调 `panel_guard.sh`，ACTIVE 存在时拒绝启动以防双写。所以
「A1 面板一直 activating 循环」多半不是面板坏了，而是在等回切；
反过来，别在 ACTIVE 存在时手动强启 A1 面板。

**回切（收到黄警后）。** 必须登录 A1 执行，不是本机 spark02：

```bash
# ① 先暂停 A2 看门狗，避免与回切竞态（曾实测撞车造成二次误接管）
ssh root@104.194.83.102 "crontab -l | sed 's|^\(.*panai-monitor.*\)$|#PAUSED \1|' | crontab -"

# ② 比对两侧 roster 是否分叉（接管期 takeover 会用冷备覆盖 A2 数据）
ssh root@93.179.112.188  'md5sum /etc/panai-panel/roster.json'
ssh root@104.194.83.102 'md5sum /etc/panai-panel/roster.json'
# 一致才放心让回切回灌；不一致先人工比对

# ③ 在 A1 上执行（自动：回灌 roster/计费 → A2 退位停面板清 ACTIVE → A1 复主）
ssh root@93.179.112.188 'bash /root/a1-standby/failback.sh'

# ④ 恢复 A2 看门狗并手动验一轮
ssh root@104.194.83.102 "crontab -l | sed 's|^#PAUSED ||' | crontab - && python3 /opt/panai-monitor.py"
# 期望输出 A1存活=True A2接管中=False
```

**计划内施工也要先暂停看门狗。** 不是因为重启会误判死（不会），
而是万一真的误接管，`failback.sh` 会把 A2 上那份旧 roster 覆盖回 A1 ——
你刚做的改动会在「看起来回切成功」的外表下被静默回滚。

2026-09-01 曾因探针退化（8443 加认证后 index.html 探测失效）+ 回切与 cron 撞车，
一天内三次误接管；现探针已改 `/healthz`、流程固化为上表。

> 这套机制目前**不在自检覆盖范围内**，也不在仓库里（脚本只存在于两台生产机上）。
> 它是已知的技术债，单独立项处理。

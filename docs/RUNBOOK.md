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

订阅域名轮询解析到四台，单台故障时客户端会落到其它节点，**不必半夜抢修**，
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

L 层会验四件事：四台是否同一张证书、剩余有效期是否 >21 天、
**ACME 挑战四台是否都能应答**、续期方式与分发钩子是否就位。

> 只跑 `certbot renew --dry-run` 不够。订阅域名轮询解析到四个 IP，
> Let's Encrypt 只随机挑一台验证——dry-run 通过可能只是恰好挑中了
> 本来就能应答的那台。必须四台逐一验。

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

处置分级（现行）：

| 行为 | 处置 |
|---|---|
| 二次代理（限量号） | 立即封号 —— 唯一会封号的情形 |
| 每节点配额用尽 | 只在用满的那台限速 100KB/s，换节点继续满速 |
| 总量封顶用尽 | 四台一起限速 |
| 账号到期 | 四台一起限速（不停用） |
| 外网 / 异地登录 | 该 IP 四台一起限速 |
| **无限量组** | **永不自动封号**（面板侧有中央守卫拦截） |

排查：

```bash
python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only H,K     # 判据 + 处置设施是否一致
```

`K 处置设施` 会核对面板的限速名单与四台节点的 nftables 集合是否一致。
不一致说明下发链路断了，不是判据的问题。

解除限速在面板操作；三类违规行为都会飞书私发给管理员。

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

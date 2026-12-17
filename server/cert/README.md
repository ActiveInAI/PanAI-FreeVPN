<!--
SPDX-License-Identifier: AGPL-3.0-or-later
PanAI-FreeVPN — 证书生命周期
Copyright (C) 2021 PanAI
-->

# TLS 证书生命周期

订阅域名轮询解析到全部节点，各入口使用**同一张证书**，但只有一台持有
`/etc/letsencrypt`（下称证书机）。这个形状带来两个必须显式解决的问题，
两个都曾经是真实故障。

## 一、验证:挑战必须每台都能应答

Let's Encrypt 做 http-01 验证时，会从轮询解析里**随机挑一个 IP** 去取
`/.well-known/acme-challenge/<token>`。只要挑中的那台不能应答，续期就失败——
和其余几台能不能应答无关。

2026-08-22 实测到的状态是:四台里一台 :80 监听都没有，`certbot renew --dry-run`
报 `Connection refused`。证书当时距到期 32 天，也就是说续期从那之后每天都会失败，
直到证书过期、229 个账号取不到订阅。

修法是**反代而不是同步**:

    证书机          :80 → 本地 webroot 供挑战文件
    其余 nginx 节点  :80 → 反代 /.well-known/acme-challenge/ 到证书机
    :80 被别的服务占的节点 → 在那个服务里加同一条反代路由

只有一处持有挑战文件。同步方案（把挑战文件拷到各入口）永远存在时序窗口——
certbot 写完文件到 LE 来取之间只有几秒，跨洲拷贝赶不上。反代没有这个窗口。

这些 :80 **只为 ACME 存在**，其余路径一律 404。

## 二、分发:续期后新证书必须到达每一台

证书机续期成功，只有它自己换上新证书。其余节点会一直用旧的直到过期。
2026-08-22 之前一个 deploy 钩子都没有——最初那份证书是手工拷过去的。

分发方向按**已有的 SSH 授权**走，不要为了图方便新增授权:

| 方向 | 手段 |
|---|---|
| 证书机 → 节点（能登录） | `renewal-hooks/deploy/panai-distribute.sh`，续期后自动触发 |
| 证书机 → 节点（不能登录） | 该节点用 `panai-cert-pull` + 每日 timer 自己拉 |

加一把 SSH 钥匙是扩权；换个方向拉取不是。能用后者就别用前者。

私钥落地一律 `600`，传输不经任何中转文件（`scp` 直达目标路径，或 `mktemp -d`
配 `trap` 清理）。

## 三、验收怎么做

不要只跑 `certbot renew --dry-run` 就算过——LE 只挑一台，dry-run 通过可能
只是恰好挑中了本来就能应答的那台。正确做法是自己放一个挑战文件，
**逐个 IP 指名去取**，全部在册入口都拿到同一份内容才算数。

探测必须从节点内部发起。从办公机打会经 HTTP 代理，代理用绝对 URI 重发请求，
按域名匹配站点的服务（如 Caddy）收到的 Host 变成 IP、不匹配任何站点，
于是返回空 200——看起来像那台坏了，其实是探针坏了。用 `--resolve` 从节点内部打。

`scripts/selftest.py` 的证书层已包含这套判据。

## 文件

| 文件 | 装在哪 | 作用 |
|---|---|---|
| `panai-distribute.sh.example` | 证书机 `/etc/letsencrypt/renewal-hooks/deploy/` | 续期后推送到可直连的节点 |
| `panai-cert-pull.example` | 拉取型节点 `/usr/local/bin/` | 拉取证书，指纹变了才重载 |
| `panai-cert-pull.service` / `.timer` | 拉取型节点 `/etc/systemd/system/` | 每日拉取 |

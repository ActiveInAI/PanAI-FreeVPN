#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — nginx 升级到 nginx.org 稳定版(在各节点执行)
# Copyright (C) 2021 PanAI
#
# 影响面:nginx 只服务订阅(2096)与面板(8443)。**VPN 流量在 443 由 xray 承载,
# 完全不受影响** —— 所以这次升级不需要"没人在线"那道闸,同事的连接一条都不会断。
# 客户端每 12 小时刷新一次订阅,几秒不可用看不出来。
#
# 顺序上守两条:
#   1. 换源之后先 apt-get -s(模拟)看会装什么,再真装 —— 换源最容易出的事
#      是把 nginx 之外的包也拖着升级;
#   2. 装完先 nginx -t 校验配置,不过就立即回滚到原包版本。1.24 → 1.30 跨了
#      三个版本,虽然这套配置(静态文件 + TLS + UA 白名单 map)不涉及任何废弃
#      指令,但"应该没问题"和"验过没问题"是两回事。
set -euo pipefail

WANT="${WANT:-1.30.4}"
STAMP=$(date +%Y%m%d-%H%M%S)
CUR=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || echo "none")
echo "  当前包版本: $CUR"

# 配置先备份:回滚时要能连配置一起还原
tar czf "/root/nginx-conf-backup-$STAMP.tar.gz" /etc/nginx 2>/dev/null || true
echo "  配置已备份: /root/nginx-conf-backup-$STAMP.tar.gz"

if [ ! -f /etc/apt/sources.list.d/nginx.list ]; then
  echo "  配置 nginx.org 官方源…"
  # 用 ASCII 装甲密钥(.asc)而不是 gpg --dearmor:apt 直接支持前者,
  # 而 gpg 在精简过的服务器镜像里未必装了(A2 就没有)。少一个依赖,少一处会失败的地方。
  install -d -m 755 /etc/apt/keyrings
  curl -fsSL -o /etc/apt/keyrings/nginx.asc https://nginx.org/keys/nginx_signing.key
  chmod 644 /etc/apt/keyrings/nginx.asc
  grep -q "BEGIN PGP PUBLIC KEY" /etc/apt/keyrings/nginx.asc || {
    echo "  ✗ 取到的不是有效公钥,已中止"; exit 1; }
  . /etc/os-release
  echo "deb [signed-by=/etc/apt/keyrings/nginx.asc] \
http://nginx.org/packages/ubuntu ${VERSION_CODENAME} nginx" \
    > /etc/apt/sources.list.d/nginx.list
  # 钉住 nginx 只从官方源取,避免 apt 在两个源之间摇摆
  printf 'Package: nginx*\nPin: origin nginx.org\nPin-Priority: 900\n' \
    > /etc/apt/preferences.d/99-nginx-org
fi

apt-get update -qq

# 模拟一遍:换源最容易出的事是顺带升级了别的包
echo "  模拟安装,确认只动 nginx:"
# 必须先滤掉空行:空串不匹配 ^(nginx|...)$,会被 grep -v 当成"牵动了别的包",
# 把一次完全正常的升级判成危险并中止 —— AMS 就是这样被误拦的。
SIM=$(apt-get -s install -y nginx 2>/dev/null | grep -E "^(Inst|Conf) " \
      | awk '{print $2}' | sort -u | grep -v '^$')
echo "${SIM:-(无变更)}" | sed 's/^/     /'
# 从 Ubuntu 包换到 nginx.org 包时,这两个变动是这次迁移必然发生的:
#   nginx-common 被移除 —— Ubuntu 把 nginx 拆成多个包,官方源是单体包
#   logrotate 被装上   —— 官方包的依赖
# 其余任何包仍然拦下。守卫的意义是"只放行已知的",不是"看着没事就放行"。
if [ -n "$SIM" ] && echo "$SIM" | grep -qvE '^(nginx(-common|-.*)?|logrotate)$'; then
  echo "  ✗ 会牵动 nginx 之外的包,已中止 —— 请人工确认后再执行"
  exit 1
fi

DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::="--force-confold" nginx
NEW=$(dpkg-query -W -f='${Version}' nginx)
echo "  已安装: $NEW"

# 官方包会新装 conf.d/default.conf(listen 80 的欢迎页)。--force-confold 只保护
# 已存在的文件,拦不住新增文件。80 口未必归 nginx —— AMS 上是 docker-proxy 占着,
# 于是 nginx 整体 bind 失败起不来,连带 2096 订阅一起断。装完立刻移走。
if [ -f /etc/nginx/conf.d/default.conf ]; then
  mv /etc/nginx/conf.d/default.conf "/root/nginx-default.conf.disabled-$STAMP"
  echo "  已移走官方包新增的 default.conf(欢迎页,且会抢 80 口)"
fi

# 先收进变量再判断,不要 `nginx -t | grep -q`:grep -q 一匹配就关管道,
# nginx 收到 SIGPIPE 非零退出,pipefail 把整条管道判成失败 —— 配置明明是好的
# 却被判成校验不过并触发回滚。AMS 的那次中断就是这么来的。
NT=$(nginx -t 2>&1 || true)
if ! printf '%s' "$NT" | grep -q "syntax is ok"; then
  echo "  ✗ 配置校验不过,回滚到 $CUR"
  printf '%s\n' "$NT" | sed 's/^/     /'
  # 回滚必须走到底:上一版在 apt 降级失败时因 set -e 直接退出,服务被留在
  # 停止状态 —— 一个会让服务停摆的回滚比不回滚更糟(A2 的中断就是这么来的)。
  set +e
  DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades "nginx=$CUR"
  systemctl restart nginx || systemctl start nginx
  sleep 2
  echo "  回滚后服务: $(systemctl is-active nginx)"
  exit 1
fi
echo "  配置校验: syntax is ok"

systemctl restart nginx
sleep 2
systemctl is-active nginx | sed 's/^/  服务: /'
echo -n "  版本: "; nginx -v 2>&1 | sed 's|.*/||'

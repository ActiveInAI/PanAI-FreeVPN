#!/bin/bash
# A1 挂掉时,在 USA-IAD-A1 一键接管面板 → https://45.11.230.84:8443/(ops 同密码)。
# 本机 xray 节点与 :2096 订阅不受影响(冷备不含节点配置)。
#
# 2026-09-24 两处修正,起因是 09-23 17:41 那次接管"宣告成功但从未服务":
#   ① 冷备里的面板配置写的是 `listen 8443 ssl`(通配)。可本机 8443 上另有
#      archgpt-web-443.conf 的 `listen 127.0.0.1:8443 ssl proxy_protocol` ——
#      同端口存在更具体的地址监听时,通配那条绑不上,面板一直没在服务,
#      而 curl 打到 proxy_protocol 监听上只会得到 `broken header`。
#      改成显式绑公网地址,两条地址不同,互不相扰。
#   ② 脚本只验 `nginx -t` 和 `systemctl` 就 echo "接管完成"。配置能解析、
#      服务在运行,都不等于端口绑上了、面板答得出话。现在必须真探到 200 才算成功,
#      否则非零退出 —— 让值守据此发"接管失败",而不是给一个打不开的地址。
set -euo pipefail
PUBIP=45.11.230.84
CONF=/etc/nginx/conf.d/panai-standalone.conf

cd /root/a1-backup
LATEST=$(ls -1t a1-backup-*.tar.gz | head -1)
echo "== 用最新冷备接管: $LATEST =="
tar xzf "$LATEST" -C / --exclude='etc/nginx/conf.d/panai-sub.conf'   # 排除本机订阅配置(证书路径与 A1 不同,覆盖会搞坏 :2096)

# 原来无条件删掉 `http2 on;` —— 那是 A2 那台老 nginx 不认新语法。
# IAD 是 nginx 1.30.x,认得;无条件删等于白白退回 HTTP/1.1。
nginx -t 2>&1 | grep -q 'http2' && sed -i '/http2 on;/d' "$CONF" || true

echo "== 把面板监听显式绑到 $PUBIP,避开 127.0.0.1:8443 的 proxy_protocol 监听 =="
sed -i "s/^\( *\)listen 8443 ssl;/\1listen $PUBIP:8443 ssl;/" "$CONF"
sed -i '/listen \[::\]:8443 ssl;/d' "$CONF"
grep -n "listen" "$CONF" | sed 's/^/   /'

systemctl daemon-reload
systemctl enable --now panai-panel-api
nginx -t && systemctl reload nginx
sleep 3

echo "== 验证(只认真探到的结果)=="
bound=$(ss -lnt 2>/dev/null | grep -c "$PUBIP:8443")
echo "   $PUBIP:8443 已绑 = $bound"
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "https://$PUBIP:8443/healthz" || echo 000)
echo "   healthz = ${code:-000}"
echo "   面板API=$(systemctl is-active panai-panel-api) nginx=$(systemctl is-active nginx) xray=$(systemctl is-active xray)"
python3 -c "import json;print('   roster',len(json.load(open('/etc/panai-panel/roster.json'))),'条')"

if [ "$bound" -lt 1 ] || [ "$code" != "200" ]; then
  echo "== 接管失败:端口没绑上或面板不答话。不要对外宣告这个地址。=="
  echo "   先查 8443 上还有哪些 server 块: grep -rn 'listen.*8443' /etc/nginx/"
  exit 1
fi

echo "== 接管完成。管理面板: https://$PUBIP:8443/ (ops 密码不变) =="
echo "注意:此后 roster 权威在 $PUBIP;A1 修复回来后勿直接启旧面板,须先跑 failback.sh 再切,避免双写分叉。"

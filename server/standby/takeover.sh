#!/bin/bash
# A1 永久挂掉时,在 USA-IAD-A1 一键接管面板。之后管理面板改用 https://45.11.230.84:8443/(ops 看板同密码)。
# A2 本身的 xray 节点不受影响(冷备不含 xray 节点配置)。存量用户在 A1 挂后已走 DNS 故障转移到荷兰/A2。
set -e
cd /root/a1-backup
LATEST=$(ls -1t a1-backup-*.tar.gz | head -1)
echo "== 用最新冷备接管: $LATEST =="
tar xzf "$LATEST" -C / --exclude='etc/nginx/conf.d/panai-sub.conf'   # 恢复面板相关;排除 A2 自己的订阅配置(A2 证书路径与 A1 不同,覆盖会搞坏 :2096)
# 原来无条件删掉 `http2 on;` —— 那是 A2 那台老 nginx 不认新语法。
# IAD 是 nginx 1.30.x,认得;无条件删等于白白退回 HTTP/1.1。
nginx -t 2>&1 | grep -q 'http2' && sed -i '/http2 on;/d' /etc/nginx/conf.d/panai-standalone.conf || true
systemctl daemon-reload
systemctl enable --now panai-panel-api
nginx -t && systemctl reload nginx
sleep 2
echo "面板API: $(systemctl is-active panai-panel-api) | nginx: $(systemctl is-active nginx) | xray(A2节点): $(systemctl is-active xray)"
python3 -c "import json;print('roster:',len(json.load(open('/etc/panai-panel/roster.json'))),'条')"
echo "== 接管完成。管理面板: https://45.11.230.84:8443/ (ops 密码不变) =="
echo "注意:此后 roster 权威在 A2;A1 修复回来后勿直接启旧面板,须先从 A2 回灌 roster 再切,避免双写分叉。"

#!/bin/bash
# A1 修复后回切(在 A1 上跑):仅当 A2 真接管过(ACTIVE 存在)才回灌 roster,防误覆盖;A2 退位撤 :8443;A1 复主。
set -e
A2=104.194.83.102; K="-i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o BatchMode=yes"
if ssh $K root@$A2 'test -f /root/a1-standby/ACTIVE' 2>/dev/null; then
  echo "== A2 曾接管(ACTIVE 在),回灌接管期间的名册/计费变更 =="
  for fn in roster.json monthly-usage.json userstats-snapshot.json node-params-baseline.json; do
    scp $K root@$A2:/etc/panai-panel/$fn /etc/panai-panel/$fn 2>/dev/null && echo "  ← $fn"
  done
else
  echo "== A2 无 ACTIVE(未真接管),跳过回灌、只交还主权(防误覆盖 A1) =="
fi
echo "== A2 退位(停面板 + 清标记 + 撤 :8443) =="
ssh $K root@$A2 'systemctl disable --now panai-panel-api 2>/dev/null; rm -f /root/a1-standby/ACTIVE /etc/nginx/conf.d/panai-standalone.conf; nginx -t >/dev/null 2>&1 && systemctl restart nginx; echo "  A2 退位完成(:2096 保留、:8443 撤)"'
echo "== A1 复主 =="
systemctl enable --now panai-panel-api
nginx -t && systemctl reload nginx
sleep 2
echo "  A1 面板=$(systemctl is-active panai-panel-api) nginx=$(systemctl is-active nginx)"
python3 -c "import json;print('  roster',len(json.load(open('/etc/panai-panel/roster.json'))),'条')"
echo "== 回切完成,主面板恢复 https://93.179.112.188:8443/ =="

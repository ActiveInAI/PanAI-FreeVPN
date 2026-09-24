#!/bin/bash
# A1 修复后回切(在 A1 上跑)。
#
# 2026-09-24 重写,原因是这个脚本在当前拓扑下**跑不完**,于是 IAD 的 ACTIVE 永远清不掉,
# 飞书每 5 分钟喊一次"双主风险":
#   ① 写死 A2=104.194.83.102(已退订)。值守 2026-09-17 就搬到 USA-IAD-A1 了。
#   ② 配 `set -e` 却对必然失败的远端 ssh 不设兜底 —— ssh 不通即整脚本中止,
#      "A1 复主"和"清 ACTIVE"都执行不到。止损动作必须在任何情况下都跑得完。
#   ③ 回灌无新旧判断。IAD 的 roster 是接管瞬间的冷备快照;A1 活着期间一直在写。
#      无条件 scp 回来 = 用旧快照覆盖更新的活数据。现在只在远端**确实更新**时才回灌。
set -uo pipefail
STANDBY_CODE=USA-IAD-A1
STANDBY=45.11.230.84
K="-i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=12"
FILES="roster.json monthly-usage.json userstats-snapshot.json node-params-baseline.json"
rc=0

echo "== 探 $STANDBY_CODE($STANDBY)=="
if ssh $K root@$STANDBY true 2>/dev/null; then
  REACHABLE=1
  echo "   ssh 可达"
else
  REACHABLE=0
  echo "   ! ssh 不可达 —— 跳过远端退位,仍继续 A1 复主(下面会提示手工收尾)"
  rc=1
fi

if [ "$REACHABLE" = 1 ] && ssh $K root@$STANDBY 'test -f /root/a1-standby/ACTIVE' 2>/dev/null; then
  echo "== $STANDBY_CODE 曾接管(ACTIVE 在),逐个文件比新旧再决定是否回灌 =="
  for fn in $FILES; do
    rmt=$(ssh $K root@$STANDBY "stat -c%Y /etc/panai-panel/$fn 2>/dev/null" || echo 0)
    loc=$(stat -c%Y "/etc/panai-panel/$fn" 2>/dev/null || echo 0)
    if [ "${rmt:-0}" -gt "${loc:-0}" ]; then
      cp -a "/etc/panai-panel/$fn" "/etc/panai-panel/$fn.pre-failback-$(date +%Y%m%d-%H%M%S)" 2>/dev/null
      if scp $K "root@$STANDBY:/etc/panai-panel/$fn" "/etc/panai-panel/$fn" 2>/dev/null; then
        echo "   ← $fn 已回灌(远端 $(date -d @$rmt '+%F %T') 比本地 $(date -d @$loc '+%F %T') 新)"
      else
        echo "   ! $fn 回灌失败,保留本地"; rc=1
      fi
    else
      echo "   · $fn 本地不更旧,跳过(远端 $(date -d @${rmt:-0} '+%F %T') / 本地 $(date -d @${loc:-0} '+%F %T'))"
    fi
  done
else
  echo "== $STANDBY_CODE 无 ACTIVE 或不可达,跳过回灌(防误覆盖 A1 的活数据)=="
fi

if [ "$REACHABLE" = 1 ]; then
  echo "== $STANDBY_CODE 退位(停面板 + 清标记 + 撤 :8443)=="
  ssh $K root@$STANDBY '
    systemctl disable --now panai-panel-api 2>/dev/null
    T=$(date +%Y%m%d-%H%M%S)
    [ -f /root/a1-standby/ACTIVE ] && mv /root/a1-standby/ACTIVE /root/a1-standby/ACTIVE.cleared-$T
    [ -f /etc/nginx/conf.d/panai-standalone.conf ] && \
      mv /etc/nginx/conf.d/panai-standalone.conf /root/a1-standby/panai-standalone.conf.retired-$T
    nginx -t >/dev/null 2>&1 && systemctl reload nginx
    echo "     退位完成(:2096 与 xray 保留、:8443 撤、ACTIVE 已清)"
  ' || { echo "   ! 远端退位未完成"; rc=1; }
fi

echo "== A1 复主 =="
systemctl enable --now panai-panel-api
nginx -t && systemctl reload nginx
sleep 2
echo "   面板API=$(systemctl is-active panai-panel-api) nginx=$(systemctl is-active nginx)"
python3 -c "import json;print('   roster',len(json.load(open('/etc/panai-panel/roster.json'))),'条')"

echo "== 复验:真探一次,别只看 systemctl =="
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 https://93.179.112.188:8443/healthz)
echo "   https://93.179.112.188:8443/healthz = ${code:-000}"
[ "$code" = "200" ] || rc=1

if [ "$rc" = 0 ]; then
  echo "== 回切完成,主面板恢复 https://93.179.112.188:8443/ =="
else
  echo "== 回切未完全成功(见上面的 ! 行)。若远端不可达,请在 $STANDBY_CODE 上手工执行: =="
  echo "     systemctl disable --now panai-panel-api"
  echo "     mv /root/a1-standby/ACTIVE /root/a1-standby/ACTIVE.cleared-\$(date +%Y%m%d-%H%M%S)"
  echo "   否则值守会持续告警'双主风险'。"
fi
exit $rc

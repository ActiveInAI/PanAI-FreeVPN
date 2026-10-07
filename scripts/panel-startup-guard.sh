#!/bin/bash
# A1 面板启动守卫(ExecCondition):仅确认备用无 ACTIVE 时允许启动。
# 接管中或身份/传输状态未知时跳过启动，保留单主约束且不触发重启风暴。
set -uo pipefail
if [ -e /root/a1-standby/PRIMARY_FENCED ] || [ -L /root/a1-standby/PRIMARY_FENCED ]; then
    echo "主面板已登记停写，跳过启动；标记不自动过期。" >&2
    exit 1
fi
A2=45.11.230.84
K="-F /dev/null -i /root/.ssh/id_ed25519 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=6 -o BatchMode=yes"
ssh $K root@$A2 'test -d /root/a1-standby && test -r /root/a1-standby && test -x /root/a1-standby || exit 2; test -e /root/a1-standby/ACTIVE || test -L /root/a1-standby/ACTIVE' 2>/dev/null
rc=$?
case "$rc" in
    1) exit 0 ;;
    0) echo "备用仍在接管，跳过主面板启动。" >&2 ;;
    *) echo "无法确认备用接管状态，跳过主面板启动。" >&2 ;;
esac
exit 1

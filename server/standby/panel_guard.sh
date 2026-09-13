#!/bin/bash
# A1 面板启动守卫(ExecStartPre):A2 明确接管中(ACTIVE 存在)才阻止 A1 面板启动=杜绝双主写;
# A2 不可达 或 无 ACTIVE → 放行(exit 0,绝不让 A2 的问题连累 A1 正常启动)。用 A1→A2 正向 ssh,不开反向通道。
A2=104.194.83.102
K="-i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o ConnectTimeout=6 -o BatchMode=yes"
if ssh $K root@$A2 'test -f /root/a1-standby/ACTIVE' 2>/dev/null; then
    echo "A2 正在接管(ACTIVE 存在),A1 面板拒绝启动以防双写。请先在 A1 跑 bash /root/a1-standby/failback.sh 回切。" >&2
    exit 1
fi
exit 0

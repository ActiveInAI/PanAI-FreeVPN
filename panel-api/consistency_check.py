#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""Reconcile enabled roster users with every configured Xray node."""

import json
import shlex
import subprocess
import time
import urllib.request

from node_policy import all_nodes, is_local, node_code, nodes_for_user
import panai_ha_state as _state
import panai_ha_config as _shared_cfg
from panai_identity import email_for

from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

D = "/etc/panai-panel/"
HELPER = "/usr/local/bin/panai-node-user"
@_state.atomic
def _cycle():
    cfg = _shared_cfg.load(D + "config.json")
    roster = _state.load("roster.json",{}) if _state.enabled() else json.load(open(D + "roster.json", encoding="utf-8"))
    nodes = all_nodes(cfg)
    key = cfg.get("node_ssh_key", "/root/.ssh/id_ed25519")


    def run(node, argv, timeout=45):
        if is_local(node):
            return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes",
             "-o", "ConnectTimeout=12", "-o", "BatchMode=yes",
             "root@" + node["address"], shlex.join(argv)],
            capture_output=True, text=True, timeout=timeout,
        )


    def ids(node):
        code = (
            "import json;"
            "c=json.load(open('/usr/local/etc/xray/config.json'));"
            "print(' '.join(cl['id'] for ib in c['inbounds'] "
            "if ib.get('tag')=='vless-in' for cl in ib['settings'].get('clients',[])))"
        )
        try:
            result = run(node, ["python3", "-c", code])
            return set(result.stdout.split()) if result.returncode == 0 else None
        except Exception:
            return None


    desired = {node_code(node): set() for node in nodes}
    by_code = {node_code(node): node for node in nodes}
    for uid, meta in roster.items():
        for node in nodes_for_user(cfg, meta):
            desired[node_code(node)].add(uid)

    known = set(roster)
    names = {uid: (meta.get("name") or uid[:8]) for uid, meta in roster.items()}
    fixed = []
    errors = []
    counts = []
    for code, node in by_code.items():
        if _state.enabled() and _state.node_is_offline(code):
            counts.append(code+"离线待恢复");continue
        have = ids(node)
        if have is None:
            errors.append(code + "不可达")
            continue
        missing = desired[code] - have
        misplaced = (have & known) - desired[code]
        counts.append(f"{code}={len(desired[code])}")
        for uid in sorted(missing):
            try:
                if _state.enabled():
                    _state.effect("user",code,{"uuid":uid,"alias":email_for(uid,roster[uid]),"present":True})
                    fixed.append("补"+names.get(uid,uid[:8])+"@"+code);continue
                result = run(node, [HELPER, "add", uid,email_for(uid,roster[uid])])
                if result.returncode == 0 and "OK" in (result.stdout or ""):
                    fixed.append(f"补{names.get(uid, uid[:8])}@{code}")
                else:
                    errors.append(f"补{names.get(uid, uid[:8])}@{code}失败")
            except Exception:
                errors.append(f"补{names.get(uid, uid[:8])}@{code}失败")
        for uid in sorted(misplaced):
            try:
                if _state.enabled():
                    _state.effect("user",code,{"uuid":uid,"alias":email_for(uid,roster[uid]),"present":False})
                    fixed.append("清"+names.get(uid,uid[:8])+"@"+code);continue
                result = run(node, [HELPER, "del", uid,email_for(uid,roster[uid])])
                if result.returncode == 0 and "OK" in (result.stdout or ""):
                    fixed.append(f"清{names.get(uid, uid[:8])}@{code}")
                else:
                    errors.append(f"清{names.get(uid, uid[:8])}@{code}失败")
            except Exception:
                errors.append(f"清{names.get(uid, uid[:8])}@{code}失败")

    if fixed or errors:
        if _state.enabled():
            import panai_ha_notifications
            message="⚠️ VPN 每日一致性核对\n时间:"+time.strftime("%Y-%m-%d %H:%M")+"\n"
            if fixed:message+="自动修复 %d 项:\n%s\n"%(len(fixed),"、".join(fixed[:25]))
            if errors:message+="异常: "+"、".join(errors[:10])+"\n"
            panai_ha_notifications.operational(cfg,message)
        else:
            if fixed or errors:
                try:
                    feishu = cfg["alerts"]["feishu"]
                    base = feishu.get("base", "https://open.feishu.cn")
                    token_req = urllib.request.Request(
                        base + "/open-apis/auth/v3/tenant_access_token/internal",
                        data=json.dumps({"app_id": feishu["app_id"],
                                         "app_secret": feishu["app_secret"]}).encode(),
                        headers={"Content-Type": "application/json"},
                    )
                    token = json.loads(urllib.request.urlopen(token_req, timeout=15).read())["tenant_access_token"]
                    message = "⚠️ VPN 每日一致性核对\n时间:" + time.strftime("%Y-%m-%d %H:%M") + "\n"
                    if fixed:
                        message += "自动修复 %d 项:\n%s\n" % (len(fixed), "、".join(fixed[:25]))
                    if errors:
                        message += "异常: " + "、".join(errors[:10]) + "\n"
                    body = {"receive_id": feishu["chat_id"], "msg_type": "text",
                            "content": json.dumps({"text": message}, ensure_ascii=False)}
                    notify = urllib.request.Request(
                        base + "/open-apis/im/v1/messages?receive_id_type=chat_id",
                        data=json.dumps(body, ensure_ascii=False).encode(),
                        headers={"Authorization": "Bearer " + token,
                                 "Content-Type": "application/json"}, method="POST",
                    )
                    urllib.request.urlopen(notify, timeout=20)
                except Exception:
                    pass


    return (counts,fixed,errors)


def main():
    counts,fixed,errors=_cycle()
    print("[%s] 核对完成: 应有%s | 修复%d | 异常%d" %
          (time.strftime("%Y-%m-%d %H:%M"), "/".join(counts), len(fixed), len(errors)))
    for item in fixed:
        print("  修复:", item)
    for item in errors:
        print("  异常:", item)


if __name__=='__main__':
    main()

"""在本节点把指定账号的 email 从 uuid 换成账号名。

stdin 传入 {"uuid": "账号名", ...}。两处都要改,缺一不可:
  · config.json  —— 持久化,不改则一重启退回 uuid
  · 运行时 API   —— rmu+adu 热生效(会断该账号当前连接,uuid 不变可自动重连)

只改需要改的:email 已等于目标名字的账号原样跳过,避免无谓断连。
"""
import json, os, subprocess, sys

CFG = "/usr/local/etc/xray/config.json"
API = "127.0.0.1:10085"
TAG = "vless-in"
want = json.load(sys.stdin)

c = json.load(open(CFG))
ibs = [x for x in c["inbounds"] if x.get("tag") == TAG]
if not ibs:
    print(json.dumps({"ok": False, "err": "NO_TAG"})); raise SystemExit(1)
ib = ibs[0]
clients = (ib.get("settings") or {}).get("clients") or []

changed, skipped, missing = [], [], []
for uid, name in want.items():
    hit = [x for x in clients if x.get("id") == uid]
    if not hit:
        missing.append(name); continue
    if hit[0].get("email") == name:
        skipped.append(name); continue
    hit[0]["email"] = name
    changed.append((uid, name, hit[0].get("level", 0)))

if changed:
    bak = CFG + ".bak-emailalias"
    if not os.path.exists(bak):
        subprocess.run(["cp", "-p", CFG, bak])
    tmp = CFG + ".tmp.json"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(c, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CFG)

applied, failed = [], []
ADU = "/tmp/.panai-alias.json"
ib2_src = ib          # 完整入站(含 port/protocol/streamSettings),adu 必需
for uid, name, lvl in changed:
    subprocess.run(["/usr/local/bin/xray", "api", "rmu", "-s", API,
                    f"-tag={TAG}", uid], capture_output=True, timeout=20)
    # adu 要的是**完整的入站定义**,只给 tag+settings 会报
    # "Listen on AnyIP but no Port(s) set in InboundDetour" —— 而 rmu 已经执行,
    # 该账号就此被摘掉且加不回去。深拷贝真实入站再替换 clients,
    # 与 /usr/local/bin/panai-node-user 的做法一致。
    ibc = json.loads(json.dumps(ib2_src))
    ibc["settings"] = dict(ibc.get("settings") or {})
    ibc["settings"]["clients"] = [{"id": uid, "email": name, "level": lvl}]
    body = {"inbounds": [ibc]}
    with open(ADU, "w", encoding="utf-8") as fh:
        json.dump(body, fh, ensure_ascii=False)
    r = subprocess.run(["/usr/local/bin/xray", "api", "adu", "-s", API, ADU],
                       capture_output=True, text=True, timeout=20)
    (applied if "Added 1 user" in (r.stdout + r.stderr) else failed).append(name)

# 迁移后**必须逐个核对运行时里人还在不在**,不在就补回去。
#
# rmu 与 adu 是两步:rmu 成功、adu 失败,该账号就被摘掉且再也连不上,
# 而脚本若只报一句 "failed" 就收工,没人会去补。灰度时这一幕真的发生了
# (adu 只给 tag+settings,报 "Listen on AnyIP but no Port(s) set")。
# 229 个账号 × 4 台,这一步缺席就是一次群体断网。
present = set()
r = subprocess.run(["/usr/local/bin/xray", "api", "inbounduser", "-s", API,
                    f"-tag={TAG}"], capture_output=True, text=True, timeout=30)
if r.returncode == 0:
    try:
        for u in (json.loads(r.stdout).get("users") or []):
            e = u.get("email") if isinstance(u, dict) else str(u)
            if e:
                present.add(e)
    except Exception:
        present = None
else:
    present = None

repaired, still_missing = [], []
if present is not None:
    for uid, name in want.items():
        cl = [x for x in clients if x.get("id") == uid]
        if not cl:
            continue
        want_email = cl[0].get("email") or uid
        if want_email in present:
            continue
        ibc = json.loads(json.dumps(ib2_src))
        ibc["settings"] = dict(ibc.get("settings") or {})
        ibc["settings"]["clients"] = [{"id": uid, "email": want_email,
                                       "level": cl[0].get("level", 0)}]
        with open(ADU, "w", encoding="utf-8") as fh:
            json.dump({"inbounds": [ibc]}, fh, ensure_ascii=False)
        rr = subprocess.run(["/usr/local/bin/xray", "api", "adu", "-s", API, ADU],
                            capture_output=True, text=True, timeout=20)
        (repaired if "Added 1 user" in (rr.stdout + rr.stderr)
         else still_missing).append(name)

# 读回核对:配置文件里是不是真的改了
c2 = json.load(open(CFG))
ib2 = [x for x in c2["inbounds"] if x.get("tag") == TAG][0]
now = {x.get("id"): x.get("email") for x in ((ib2.get("settings") or {}).get("clients") or [])}
verified = sum(1 for uid, name in want.items() if now.get(uid) == name)
print(json.dumps({"ok": not still_missing, "changed": len(changed),
                  "skipped": len(skipped), "missing": missing,
                  "applied": len(applied), "adu_failed": failed,
                  "repaired": repaired, "still_missing": still_missing,
                  "runtime_checked": present is not None,
                  "verified_in_config": verified, "want": len(want)},
                 ensure_ascii=False))

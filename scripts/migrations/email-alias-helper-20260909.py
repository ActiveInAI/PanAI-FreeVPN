"""把节点上的 panai-node-user 改成:email 用账号名,而不是 uuid。

add 时多接一个可选参数 <name>。没给就回落 uuid —— 保持与旧调用方兼容,
不会因为面板还没升级就加不了用户。
"""
import os, re, subprocess
H = "/usr/local/bin/panai-node-user"
src = open(H, encoding="utf-8").read()
if "PANAI_EMAIL_ALIAS" in src:
    print("已改过,跳过"); raise SystemExit
old_head = 'op,uid=sys.argv[1],sys.argv[2]'
new_head = ('op,uid=sys.argv[1],sys.argv[2]\n'
            '# PANAI_EMAIL_ALIAS: email 不再用 uuid —— 它会原样进 access.log,\n'
            '# 而 uuid 就是 VLESS 凭据本体。第三个参数是账号名,缺省回落 uuid。\n'
            'em=sys.argv[3] if len(sys.argv)>3 and sys.argv[3].strip() else uid')
assert src.count(old_head) == 1, "头部锚点不唯一"
src = src.replace(old_head, new_head, 1)
n = src.count('{"id":uid,"email":uid}')
assert n == 2, f"预期 2 处 email=uid,实际 {n}"
src = src.replace('{"id":uid,"email":uid}', '{"id":uid,"email":em}')
bak = H + ".bak-emailalias"
if not os.path.exists(bak):
    subprocess.run(["cp", "-p", H, bak])
tmp = H + ".tmp"
open(tmp, "w", encoding="utf-8").write(src)
os.chmod(tmp, 0o755)
os.replace(tmp, H)
r = subprocess.run(["python3", "-m", "py_compile", H], capture_output=True, text=True)
print("已改写并编译" if r.returncode == 0 else "编译失败:" + (r.stderr or "")[:120])

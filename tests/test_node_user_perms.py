"""panai-node-user 写凭据时的权限判据。

2026-09-24 查出的缺陷:脚本用 `open(tmp,"w")` 建临时文件再 `os.replace`。
os.replace 换的是整个 inode —— 新建的 tmp 按 root 的 umask 通常是 644 root:root,
于是 config.json 原本 640 root:nogroup 的加固被悄悄抹掉。**每加删一个账号,
全部 client 的 uuid 就退回全局可读一次**,没有任何报错。
xray 以 nobody 运行、面向公网,进程一旦被攻破就能读走全部凭据。

同一段里还有第二处:`/tmp/.nodeadu.json` 存着本次要加的那个 uuid,
建在人人可列的 /tmp 且是 644。

判据因此落在"文件最终的权限位"上,而不是"代码里有没有 chmod" ——
后者被注释、被 umask 削掉、被 os.replace 绕过,三种情况都照样满足。
"""
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "panel-api/node-scripts/panai-node-user"
UID = "11111111-2222-3333-4444-555555555555"


def base_config():
    return {"inbounds": [{"tag": "vless-in", "settings": {"clients": [
        {"id": "00000000-0000-0000-0000-000000000000", "email": "既有账号"}]}}]}


@unittest.skipUnless(SCRIPT.exists(), f"{SCRIPT} 不存在")
class NodeUserPermissionTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="nodeuser-")
        self.addCleanup(self.td.cleanup)
        self.tmp = pathlib.Path(self.td.name)
        self.cfg = self.tmp / "config.json"
        self.cfg.write_text(json.dumps(base_config()), encoding="utf-8")
        # 假 xray:把收到的文件的权限位记下来,证明凭据没有以 644 在 /tmp 摊开过
        self.seen = self.tmp / "adu-mode.txt"
        self.xray = self.tmp / "xray"
        self.xray.write_text(
            "#!/usr/bin/env python3\n"
            "import os,sys\n"
            f"open({str(self.seen)!r},'w').write(oct(os.stat(sys.argv[-1]).st_mode & 0o777))\n"
            "print('Added 1 user')\n", encoding="utf-8")
        self.xray.chmod(0o755)

    def run_script(self, *args, umask=0o022):
        env = dict(os.environ, PANAI_NODE_CFG=str(self.cfg),
                   PANAI_XRAY_BIN=str(self.xray), PANAI_XRAY_API="127.0.0.1:1")
        # 用一层 shell 设 umask:真实调用方(面板经 ssh)的 umask 不由我们决定,
        # 判据必须在任意 umask 下都成立。
        cmd = f"umask {umask:03o}; exec {sys.executable} {SCRIPT} " + " ".join(args)
        return subprocess.run(["bash", "-c", cmd], env=env,
                              capture_output=True, text=True, timeout=60)

    def mode(self):
        return stat.S_IMODE(self.cfg.stat().st_mode)

    def test_add_keeps_config_not_world_readable(self):
        r = self.run_script("add", UID, "研发专用-001")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.mode(), 0o640, f"config.json = {self.mode():o},凭据全局可读")

    def test_del_keeps_config_not_world_readable(self):
        r = self.run_script("del", UID)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.mode(), 0o640, f"config.json = {self.mode():o}")

    def test_loose_permission_is_tightened_not_inherited(self):
        """原文件已经是 644 时,不该把松的那个继承下去。"""
        self.cfg.chmod(0o644)
        self.run_script("add", UID, "研发专用-001")
        self.assertEqual(self.mode(), 0o640)

    def test_permissive_umask_does_not_widen_the_file(self):
        """umask 000 下 open(...,0o640) 仍是 640;若实现退回 open(path,'w') 就会变 666。"""
        self.run_script("add", UID, "研发专用-001", umask=0o000)
        self.assertEqual(self.mode(), 0o640,
                         f"umask 000 下写出 {self.mode():o} —— 权限依赖了 umask")

    def test_restrictive_umask_does_not_lock_xray_out(self):
        """umask 077 下不能退化成 600 —— xray 以 nobody 运行,读不到就起不来。

        umask 只会**去掉**权限位,所以 0o640 在 umask 022/000 下恰好都还是 640;
        单看那两种 umask,显式 fchmod 像是冗余的。umask 077 才让它变成必需:
        少了它这里会写出 600,节点下次重启时 xray 读不到配置,静默失效。
        """
        self.run_script("add", UID, "研发专用-001", umask=0o077)
        self.assertEqual(self.mode(), 0o640,
                         f"umask 077 下写出 {self.mode():o},xray(nobody) 将读不到配置")

    def test_hot_add_payload_is_owner_only(self):
        """热加载那份临时文件带着 uuid,建在 /tmp,必须 600。"""
        self.run_script("add", UID, "研发专用-001", umask=0o000)
        self.assertTrue(self.seen.exists(), "假 xray 没被调到")
        self.assertEqual(self.seen.read_text(encoding="utf-8"), "0o600")

    def test_email_is_the_account_name_not_the_uuid(self):
        """email 会原样进 access.log,而 uuid 就是凭据本体。

        仓库里这份一度落后于生产:生产已改用账号名,仓库还是 email=uid。
        照仓库部署一次就会把明文 uuid 写回日志。
        """
        self.run_script("add", UID, "研发专用-001")
        c = json.loads(self.cfg.read_text(encoding="utf-8"))
        added = [x for x in c["inbounds"][0]["settings"]["clients"] if x["id"] == UID]
        self.assertEqual(len(added), 1)
        self.assertEqual(added[0]["email"], "研发专用-001")
        self.assertNotEqual(added[0]["email"], UID)

    def test_missing_name_falls_back_to_uuid(self):
        """缺名字时回落 uuid —— 这是既有行为,改权限不该顺手改掉它。"""
        self.run_script("add", UID)
        c = json.loads(self.cfg.read_text(encoding="utf-8"))
        added = [x for x in c["inbounds"][0]["settings"]["clients"] if x["id"] == UID]
        self.assertEqual(added[0]["email"], UID)


if __name__ == "__main__":
    unittest.main()

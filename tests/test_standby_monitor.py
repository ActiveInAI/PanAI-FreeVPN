"""A1 双主值守(server/standby/panai-monitor.py)的判据。

这套东西在 2026-09-24 之前**没有任何自动化测试**,代价是 09-23 那次事故:
接管脚本里 `nginx -t` 和 `systemctl` 都成功,于是值守无条件写下 ACTIVE、
发出"接管完成,管理面板改用 https://…:8443/"。可那台的 8443 早被
archgpt-web-443.conf 的 `listen 127.0.0.1:8443 ssl proxy_protocol` 占住,
面板从未绑上 —— 通告出去的地址打不开,而 ACTIVE 再也清不掉,
"双主风险"每 5 分钟一条刷了整夜。

所以判据落在三处,都是当时失效的地方:
  · 只有**真探到 200** 才算接管成功、才写 ACTIVE
  · 告警里的地址必须是本机的,不能是已退订的 A2
  · 同一状态要抑制重发,但抑制窗口过后必须还能再喊

测的是真文件:假 curl 进 PATH、本地假飞书录下消息原文。
判据看"发出去的是什么",不是"有没有调 feishu()" —— 后者对上面三条一条都测不出。
"""
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MON = ROOT / "server/standby/panai-monitor.py"
A1_IP = "127.0.0.2"     # 只用于拼 URL 给假 curl 认;别指望它"连不上" ——
SELF_IP = "127.0.0.3"   # 机器上常有 0.0.0.0:443 通配监听,任何 IP 的 TCP 443 都会成功,
                        # 所以 /dev/tcp 那条回落路径必须靠假 timeout 拦,不能靠挑 IP。


class _Feishu(http.server.BaseHTTPRequestHandler):
    sent: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "tenant_access_token" in self.path:
            payload = {"tenant_access_token": "t-test"}
        else:
            try:
                _Feishu.sent.append(json.loads(json.loads(body)["content"])["text"])
            except Exception as exc:                              # noqa: BLE001
                _Feishu.sent.append(f"<解析失败 {exc}>")
            payload = {"code": 0}
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


@unittest.skipUnless(MON.exists(), f"{MON} 不在仓库里")
class StandbyMonitorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _Feishu)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.td = tempfile.TemporaryDirectory(prefix="standby-")
        cls.tmp = pathlib.Path(cls.td.name)
        binp = cls.tmp / "bin"
        binp.mkdir()
        (binp / "curl").write_text(
            "#!/usr/bin/env python3\n"
            "import json,os,sys\n"
            "m=json.load(open(os.environ['FAKE_CURL_MAP']))\n"
            "u=' '.join(sys.argv[1:])\n"
            "print(next((v for k,v in m.items() if k in u), '000'), end='')\n",
            encoding="utf-8")
        (binp / "curl").chmod(0o755)
        (binp / 'ssh').write_text(
            '#!/usr/bin/env python3\n'
            'import json,os,sys\n'
            'nonce=sys.argv[-1].split()[-1]\n'
            'valid=os.environ.get("FAKE_WRITER_PROOF")=="valid"\n'
            'print(json.dumps({"operation_id":nonce,"fence_operation_id":nonce,\n'
            ' "fence_phase":"writers_stopped","writer_policy_verified":valid,\n'
            ' "safe_to_takeover":valid}))\n')
        (binp / 'ssh').chmod(0o755)
        (binp / "timeout").write_text(
            "#!/usr/bin/env python3\n"
            "import os,sys\n"
            "sys.exit(0 if os.environ.get('FAKE_TCP443') == 'up' else 1)\n",
            encoding="utf-8")
        (binp / "timeout").chmod(0o755)
        cls.bin = binp
        (cls.tmp / 'sitecustomize.py').write_text(
            'import socket,os\n'
            '_original=socket.create_connection\n'
            'class Connected:\n'
            ' def __enter__(self): return self\n'
            ' def __exit__(self,*args): return False\n'
            'def create(address,*args,**kwargs):\n'
            ' if address[1]==443 and address[0]==os.environ.get("STANDBY_A1"):\n'
            '  if os.environ.get("FAKE_TCP443")=="up": return Connected()\n'
            '  raise OSError("simulated unreachable peer")\n'
            ' return _original(address,*args,**kwargs)\n'
            'socket.create_connection=create\n')
        with (cls.tmp / 'sitecustomize.py').open('a') as output:
            output.write(
                'import urllib.request,json\n'
                '_build=urllib.request.build_opener\n'
                'class LocalResponse:\n'
                ' status=200\n'
                ' def __enter__(self): return self\n'
                ' def __exit__(self,*args): return False\n'
                ' def read(self,*args): return json.dumps({"version":"fixture"} if os.environ.get("FAKE_LOCAL_API")=="up" else {}).encode()\n'
                'def build(*args,**kwargs):\n'
                ' opener=_build(*args,**kwargs);original=opener.open\n'
                ' def opened(url,*a,**kw):\n'
                '  if url=="http://127.0.0.1:9009/panel/info/": return LocalResponse()\n'
                '  return original(url,*a,**kw)\n'
                ' opener.open=opened;return opener\n'
                'urllib.request.build_opener=build\n')
        cls.cfg = cls.tmp / "monitor.json"
        cls.cfg.write_text(json.dumps({"feishu": {"app_id": "a", "app_secret": "s",
                                                  "chat_id": "oc_test", "base": cls.base}}),
                           encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.td.cleanup()

    def run_round(self, name, *, a1_code, self_code, takeover_rc, pre_active,
                  pre_stamp_fresh=False, split_every=21600, host_up=None, grace_pending=False,
                  writer_proof='valid', local_api_up=None):
        """跑一轮值守,返回 (本轮发出的消息, ACTIVE 是否存在)。"""
        d = self.tmp / name
        d.mkdir(exist_ok=True)
        active, stamp = d / "ACTIVE", d / "last-split-alert"
        if pre_active:
            active.write_text("2026-09-23 17:41", encoding="utf-8")
        elif active.exists():
            active.unlink()
        if pre_stamp_fresh:
            stamp.write_text("now", encoding="utf-8")
        elif stamp.exists():
            stamp.unlink()
        if (d / "last-takeover-try").exists():
            (d / "last-takeover-try").unlink()

        tk = d / "takeover.sh"
        tk.write_text(f"#!/bin/bash\necho '假接管输出'\nexit {takeover_rc}\n", encoding="utf-8")
        tk.chmod(0o755)
        cmap = d / "curlmap.json"
        cmap.write_text(json.dumps({A1_IP: a1_code, SELF_IP: self_code}),
                        encoding="utf-8")
        unavailable = d / 'unavailable-since'
        unavailable.write_text('test observation')
        if not grace_pending:
            import time
            os.utime(unavailable, (time.time()-300, time.time()-300))

        env = dict(os.environ,
                   PATH=f"{self.bin}:{os.environ['PATH']}",
                   PYTHONPATH=str(self.tmp),
                   FAKE_CURL_MAP=str(cmap),
                   FAKE_WRITER_PROOF=writer_proof,
                   FAKE_LOCAL_API=('up' if (local_api_up if local_api_up is not None else self_code=='200') else 'down'),
                   FAKE_TCP443=("up" if (host_up if host_up is not None else a1_code == "200") else "down"),
                   STANDBY_DIR=str(d), STANDBY_A1=A1_IP, STANDBY_SELF_IP=SELF_IP,
                   STANDBY_SELF_CODE="USA-IAD-A1", STANDBY_CFG=str(self.cfg),
                   STANDBY_TAKEOVER=str(tk), STANDBY_SPLIT_EVERY=str(split_every),
                   STANDBY_PROBE_GAP="0")
        before = len(_Feishu.sent)
        r = subprocess.run([sys.executable, str(MON)], env=env,
                           capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, f"值守异常退出:{(r.stderr or '')[-300:]}")
        return _Feishu.sent[before:], active.exists()

    def test_takeover_success_announces_own_address(self):
        msgs, act = self.run_round("ok", a1_code="000", self_code="200",
                                   takeover_rc=0, pre_active=False)
        self.assertEqual(len(msgs), 1, msgs)
        self.assertIn("已自动接管", msgs[0])
        self.assertIn(SELF_IP, msgs[0])
        self.assertNotIn("104.194.83.102", msgs[0])   # 已退订的 A2
        self.assertTrue(act, "接管成功却没置 ACTIVE")

    def test_nonzero_takeover_does_not_claim_success(self):
        msgs, act = self.run_round("rcfail", a1_code="000", self_code="200",
                                   takeover_rc=1, pre_active=False)
        self.assertEqual(len(msgs), 1, msgs)
        self.assertIn("失败", msgs[0])
        self.assertFalse(act, "接管失败却置了 ACTIVE —— 这个标记之后清不掉")

    def test_script_says_ok_but_panel_unreachable(self):
        """09-23 的真实失效式:脚本零退出,端口却没绑上。"""
        msgs, act = self.run_round("falsegreen", a1_code="000", self_code="000",
                                   takeover_rc=0, pre_active=False)
        self.assertEqual(len(msgs), 1, msgs)
        self.assertIn("失败", msgs[0])
        self.assertNotIn("已自动接管", msgs[0], "把人指向了一个打不开的面板")
        self.assertFalse(act)

    def test_split_brain_alerts_once_then_throttles(self):
        msgs, _ = self.run_round("split", a1_code="200", self_code="200",
                                 takeover_rc=0, pre_active=True)
        self.assertEqual(len(msgs), 1, msgs)
        self.assertIn("双主风险", msgs[0])
        again, _ = self.run_round("split", a1_code="200", self_code="200",
                                  takeover_rc=0, pre_active=True, pre_stamp_fresh=True)
        self.assertEqual(again, [], "同一状态重复发 = 每 5 分钟一条,刷屏的根因")

    def test_throttle_expires_rather_than_silencing_forever(self):
        msgs, _ = self.run_round("expire", a1_code="200", self_code="200",
                                 takeover_rc=0, pre_active=True,
                                 pre_stamp_fresh=True, split_every=0)
        self.assertEqual(len(msgs), 1, "抑制窗口过后必须还能再喊,否则等于永久闭嘴")
        self.assertIn("双主风险", msgs[0])

    def test_healthy_state_is_silent(self):
        msgs, _ = self.run_round("normal", a1_code="200", self_code="200",
                                 takeover_rc=0, pre_active=False)
        self.assertEqual(msgs, [], "一切正常时不该发告警")

    def test_host_reachable_but_api_failed_does_not_take_over(self):
        msgs, active = self.run_round('host-only', a1_code='502', self_code='200',
                                     takeover_rc=0, pre_active=False, host_up=True)
        self.assertEqual(msgs, [])
        self.assertFalse(active)

    def test_startup_grace_prevents_immediate_takeover(self):
        msgs, active = self.run_round('startup-grace', a1_code='000', self_code='200',
                                     takeover_rc=0, pre_active=False, grace_pending=True)
        self.assertEqual(msgs, [])
        self.assertFalse(active)

    def test_unverified_writer_policy_prevents_takeover(self):
        msgs, active = self.run_round('missing-proof', a1_code='000', self_code='200',
                                     takeover_rc=0, pre_active=False, writer_proof='invalid')
        self.assertEqual(msgs, [])
        self.assertFalse(active)
        self.assertFalse((self.tmp / 'missing-proof' / 'last-takeover-try').exists())

    def test_peer_proxy_200_cannot_claim_local_takeover_success(self):
        msgs, active = self.run_round('peer-only', a1_code='000', self_code='200',
                                     takeover_rc=0, pre_active=False, local_api_up=False)
        self.assertFalse(active)
        self.assertEqual(len(msgs),1)
        self.assertIn('失败',msgs[0])
        self.assertIn('local_api_unavailable',msgs[0])

    def test_no_message_carries_retired_a2_identity(self):
        self.assertFalse([m for m in _Feishu.sent if "104.194.83.102" in m])
        self.assertFalse([m for m in _Feishu.sent if "A2 已" in m])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# PanAI-FreeVPN — Xray Reality VPN 运维与全平台接入工具
# Copyright (C) 2026 ActiveInAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""自研后端（9009）的「自动部署」参考 handler。

面板前端 POST 同源 `/deploy/kiwivm`（反代到本服务），本服务调 `src/deploy-remote.py`
执行「KiwiVM 重装 → SSH 推 deploy-reality-node.sh → 抓 vless://」，回 {ok, vless, log}。

分两层，便于嵌入任意框架：
  - deploy_kiwivm(req, ...)  —— 框架无关核心，subprocess 可注入（离线可测）
  - FastAPI app / router      —— 仅在已装 fastapi 时构建；负责鉴权 + 入参 + 调核心

安全（默认安全，缺配置即拒绝）：
  - 鉴权：请求头 Hiddify-API-Key 必须在环境变量 PANAI_DEPLOY_KEYS（逗号分隔）白名单内；
    未配置白名单 = 一律拒绝（不留裸奔口）。
  - 该端点能重装任意 VPS，必须只暴露在面板反代之后、加 HTTPS，勿直接公网裸放。
  - 不记录 api_key（日志里打码）。

依赖（9009 后端机器上）：pip install fastapi uvicorn paramiko
运行：python3 server/deploy-api-handler.py   # 默认 127.0.0.1:9009
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# deploy-remote.py 默认在 src/；可用环境变量覆盖（9009 上文件布局可能不同）
DEPLOY_REMOTE_SCRIPT = os.environ.get("DEPLOY_REMOTE_SCRIPT", str(REPO / "src" / "deploy-remote.py"))
DEPLOY_PYTHON = os.environ.get("DEPLOY_PYTHON", sys.executable)
NODE_CODE_RE = re.compile(r"^[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+$")
VLESS_RE = re.compile(r"vless://\S+")


class DeployError(ValueError):
    """入参非法（→ 前端 400）。"""


def _subprocess_runner(cmd: list[str], env: dict, timeout: int) -> tuple[int, str, str]:
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout or "", p.stderr or ""


def _tail(text: str, limit: int = 4000) -> str:
    return text if len(text) <= limit else text[-limit:]


def deploy_kiwivm(req: dict, *, runner=None, timeout: int = 1800) -> dict:
    """框架无关核心：校验入参 → 调 deploy-remote.py → 解析结果。

    runner(cmd, env, timeout) -> (returncode, stdout, stderr)；默认走 subprocess，
    测试可注入桩。凭据走子进程环境变量，不进 argv（避免 ps 泄露）。
    """
    code = str(req.get("node_code", "")).upper()
    if not NODE_CODE_RE.match(code):
        raise DeployError("节点代码格式应为 USA-LAX-A1")
    veid = str(req.get("veid", "")).strip()
    api_key = str(req.get("api_key", "")).strip()
    if not veid or not api_key:
        raise DeployError("缺少 KiwiVM veid / api_key")

    sni = str(req.get("sni") or "www.microsoft.com")
    port = str(req.get("port") or 443)
    label = str(req.get("label") or "")
    country = str(req.get("country") or "")
    register = bool(req.get("register", True))

    if not Path(DEPLOY_REMOTE_SCRIPT).is_file():
        return {"ok": False, "error": f"找不到 deploy-remote.py：{DEPLOY_REMOTE_SCRIPT}"}

    cmd = [
        DEPLOY_PYTHON, DEPLOY_REMOTE_SCRIPT,
        "--provider", "kiwivm",
        "--node-code", code,
        "--label", label,
        "--country", country,
        "--sni", sni,
        "--port", port,
    ]
    if register:
        cmd.append("--register")
    env = dict(os.environ)
    env["KIWIVM_VEID"] = veid
    env["KIWIVM_API_KEY"] = api_key

    run = runner or _subprocess_runner
    try:
        rc, out, err = run(cmd, env, timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"部署超时（>{timeout}s）"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"部署进程异常：{exc}"}

    log = _tail(out + ("\n--- stderr ---\n" + err if err.strip() else ""))
    m = VLESS_RE.search(out)
    if rc == 0 and m:
        return {"ok": True, "vless": m.group(0), "log": log}
    return {"ok": False, "error": f"部署失败（退出码 {rc}）", "log": log}


def auth_ok(api_key_header: str | None) -> bool:
    """请求头 Hiddify-API-Key 必须在 PANAI_DEPLOY_KEYS 白名单内。未配置 = 拒绝。"""
    allowed = [k.strip() for k in os.environ.get("PANAI_DEPLOY_KEYS", "").split(",") if k.strip()]
    return bool(api_key_header) and api_key_header in allowed


# ── FastAPI 包装（仅在已装 fastapi 时构建）────────────────────────────────
def build_app():
    from fastapi import Body, FastAPI, Header, HTTPException
    from fastapi.responses import JSONResponse

    app = FastAPI(title="PanAI-FreeVPN Deploy API", version="1.0")

    @app.post("/deploy/kiwivm")
    def deploy(  # noqa: ANN202
        payload: dict = Body(...),
        hiddify_api_key: str | None = Header(default=None, alias="Hiddify-API-Key"),
    ):
        if not auth_ok(hiddify_api_key):
            raise HTTPException(status_code=401, detail="未授权（Hiddify-API-Key 不在部署白名单）")
        try:
            result = deploy_kiwivm(payload)
        except DeployError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(result, status_code=200 if result.get("ok") else 502)

    @app.get("/deploy/health")
    def health():  # noqa: ANN202
        return {"ok": True, "script": DEPLOY_REMOTE_SCRIPT,
                "script_present": Path(DEPLOY_REMOTE_SCRIPT).is_file()}

    return app


def _selftest() -> int:
    """离线自测：鉴权 + 入参校验 + 桩 runner 下的结果解析。不触网、不起服务。"""
    # —— 鉴权：未配置白名单 → 拒绝；配置后命中才放行 ——
    os.environ.pop("PANAI_DEPLOY_KEYS", None)
    assert auth_ok("anything") is False
    os.environ["PANAI_DEPLOY_KEYS"] = "adminuuid-1, adminuuid-2"
    assert auth_ok("adminuuid-2") is True
    assert auth_ok("nope") is False
    assert auth_ok(None) is False

    # —— 入参校验 ——
    for bad in ({}, {"node_code": "bad"}, {"node_code": "USA-LAX-A1"},
                {"node_code": "USA-LAX-A1", "veid": "1"}):
        try:
            deploy_kiwivm(bad)
            raise AssertionError(f"应拒绝非法入参：{bad}")
        except DeployError:
            pass

    good = {"node_code": "usa-lax-a1", "veid": "123", "api_key": "SECRETKEY123",
            "label": "x", "country": "US"}

    # —— 成功路径（桩 runner 模拟部署脚本输出含 vless://）——
    sample_out = ("[*] ...\nvless://uuid@1.2.3.4:443?type=tcp&security=reality&"
                  "pbk=K&sid=S&sni=www.microsoft.com&fp=chrome#USA-LAX-A1\n部署完成。\n")
    seen = {}

    def ok_runner(cmd, env, timeout):
        seen["cmd"], seen["env"] = cmd, env
        return 0, sample_out, ""

    res = deploy_kiwivm(good, runner=ok_runner)
    assert res["ok"] is True and res["vless"].startswith("vless://"), res
    # 凭据进 env 不进 argv
    assert "SECRETKEY123" not in " ".join(seen["cmd"]), "api_key 不应出现在命令行参数"
    assert seen["env"]["KIWIVM_VEID"] == "123" and seen["env"]["KIWIVM_API_KEY"] == "SECRETKEY123"
    assert "--register" in seen["cmd"]  # register 默认 True
    assert "USA-LAX-A1" in seen["cmd"]  # node_code 已大写

    # —— 失败路径（退出码非 0 / 无 vless）——
    res2 = deploy_kiwivm(good, runner=lambda c, e, t: (1, "boom", "stderr detail"))
    assert res2["ok"] is False and "退出码 1" in res2["error"], res2
    assert "stderr detail" in res2["log"], res2

    # —— register=False 不传 --register ——
    res3 = deploy_kiwivm({**good, "register": False}, runner=ok_runner)
    assert res3["ok"] is True
    assert "--register" not in seen["cmd"]

    print("deploy-api-handler selftest: OK")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(_selftest())
    import uvicorn

    host = os.environ.get("DEPLOY_API_HOST", "127.0.0.1")
    port = int(os.environ.get("DEPLOY_API_PORT", "9009"))
    uvicorn.run(build_app(), host=host, port=port)

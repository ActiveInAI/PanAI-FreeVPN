#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — Xray Reality VPN 运维与全平台接入工具
# Copyright (C) 2021 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""VPS 供应商驱动注册表（Registry over Enum）。

每个供应商实现统一 Provider 接口；编排层 (deploy-remote.py) 只认接口，不认厂商。
新增一家厂商 = 加一个 @register("name") 子类，无需改编排层。

凭据安全约定：驱动只持有「可重置」的厂商 API 凭据（如 KiwiVM 的 veid + api_key）。
重装系统时由厂商临时生成的 root 密码是「用完即抛」的瞬时值，不落库。
"""
from __future__ import annotations

import json
import socket
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

# 搬瓦工返佣链接：free-VPN 不直接收费，靠 VPS 返佣变现。KiwiVM 无开机 API，
# 「买机器」一步必须经此链接人工下单，API 仅接管「重装 → 部署」。
BANDWAGON_AFFILIATE_URL = "https://bandwagonhost.com/aff.php?aff=81547"


class ProviderError(RuntimeError):
    """厂商 API 调用失败。"""


class NotSupported(ProviderError):
    """该厂商不支持此能力（诚实标注，不伪造）。"""


_REGISTRY: dict[str, type["Provider"]] = {}


def register(name: str):
    def deco(cls: type["Provider"]) -> type["Provider"]:
        cls.name = name
        _REGISTRY[name] = cls
        return cls

    return deco


def available() -> list[str]:
    return sorted(_REGISTRY)


def get_provider(name: str, **creds) -> "Provider":
    try:
        cls = _REGISTRY[name]
    except KeyError:
        raise ProviderError(f"未知供应商 {name!r}；已注册：{', '.join(available())}") from None
    return cls(**creds)


class Provider:
    """供应商驱动接口。

    能力标志：
      can_create  —— 是否支持 API 全自动「开新机」。False 时 create_instance 抛 NotSupported，
                     并在异常里给出人工下单入口（如返佣链接）。
    """

    name: str = "base"
    can_create: bool = False

    # —— 开机（仅 can_create=True 的厂商实现）——
    def create_instance(self, *, region: str, plan: str, os_image: str) -> dict:
        raise NotSupported(f"{self.name} 不支持 API 开机")

    # —— 以下为「已有机器」的运维，所有厂商都应实现 ——
    def service_info(self) -> dict:
        raise NotImplementedError

    def available_os(self) -> list[str]:
        raise NotImplementedError

    def reinstall_os(self, template: str) -> str:
        """重装系统，返回厂商临时生成的新 root 密码（瞬时值，勿落库）。"""
        raise NotImplementedError

    def public_ip(self) -> str:
        raise NotImplementedError

    def ssh_port(self) -> int:
        return 22

    def destroy(self) -> None:
        raise NotSupported(f"{self.name} 不支持 API 销毁")

    # —— 通用：等 SSH 起来（重装后轮询 TCP 22）——
    def wait_ssh_ready(self, *, timeout: int = 600, interval: int = 10) -> bool:
        ip, port = self.public_ip(), self.ssh_port()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((ip, port), timeout=5):
                    return True
            except OSError:
                time.sleep(interval)
        return False


@register("kiwivm")
class KiwiVMProvider(Provider):
    """搬瓦工 BandwagonHost / KiwiVM 驱动。

    KiwiVM API 只能管「已有机器」（重装/重启/查信息），不能 API 开机。
    凭据 = veid + api_key（客户区 KiwiVM 控制面板可查、可重置）。
    API 文档：https://kiwivm.64clouds.com/  端点基址 https://api.64clouds.com/v1/
    """

    can_create = False
    API_BASE = "https://api.64clouds.com/v1/"
    AFFILIATE_URL = BANDWAGON_AFFILIATE_URL

    def __init__(self, *, veid: str, api_key: str, timeout: int = 30):
        if not veid or not api_key:
            raise ProviderError("KiwiVM 需要 veid 与 api_key")
        self.veid = str(veid)
        self.api_key = str(api_key)
        self.timeout = timeout

    # —— 底层调用：_fetch_json 只负责取数（测试可覆盖），_call 负责判错 ——
    def _fetch_json(self, action: str, **params) -> dict:
        query = {"veid": self.veid, "api_key": self.api_key, **params}
        url = f"{self.API_BASE}{action}?{urlencode(query)}"
        req = Request(url, headers={"User-Agent": "PanAI-FreeVPN/kiwivm"})
        try:
            with urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (固定 https 主机)
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 网络/解析统一归为 ProviderError
            raise ProviderError(f"KiwiVM {action} 调用失败：{exc}") from exc

    def _call(self, action: str, **params) -> dict:
        data = self._fetch_json(action, **params)
        # KiwiVM 约定 error==0 为成功，否则 message 带原因
        if isinstance(data, dict) and data.get("error"):
            raise ProviderError(f"KiwiVM {action} 返回错误：{data.get('message') or data}")
        return data

    def create_instance(self, *, region: str = "", plan: str = "", os_image: str = "") -> dict:
        raise NotSupported(
            "KiwiVM 不支持 API 开机；请经推广链接人工下单后回填 veid/api_key 走重装部署：\n"
            f"  {self.AFFILIATE_URL}"
        )

    def service_info(self) -> dict:
        return self._call("getServiceInfo")

    def available_os(self) -> list[str]:
        data = self._call("getAvailableOS")
        # 容错：不同版本返回 templates / installed 字段
        templates = data.get("templates") or data.get("availableOS") or []
        return [str(t) for t in templates]

    def pick_ubuntu(self, templates: list[str] | None = None) -> str:
        """优先选最新 Ubuntu LTS 的 x86_64 模板（对齐最新稳定版策略）。"""
        templates = templates if templates is not None else self.available_os()
        prefs = ("ubuntu-24.04", "ubuntu-22.04", "ubuntu-20.04", "ubuntu")
        for pref in prefs:
            for t in templates:
                tl = t.lower()
                if tl.startswith(pref) and ("x86_64" in tl or "amd64" in tl or "-64" in tl):
                    return t
        for pref in prefs:
            for t in templates:
                if t.lower().startswith(pref):
                    return t
        raise ProviderError(f"未找到可用的 Ubuntu 模板；可用：{templates}")

    def reinstall_os(self, template: str) -> str:
        data = self._call("reinstallOS", os=template)
        # 容错：新 root 密码字段名在不同版本为 rootpassword / password / notificationEmail 文案
        pwd = data.get("rootpassword") or data.get("password") or data.get("root_password")
        if not pwd:
            raise ProviderError(f"reinstallOS 未返回 root 密码（请用真机响应校验字段名）：{data}")
        return str(pwd)

    def public_ip(self) -> str:
        info = self.service_info()
        ips = info.get("ip_addresses") or info.get("ipAddresses") or []
        if not ips:
            raise ProviderError(f"getServiceInfo 未返回 IP（请校验字段名）：{info}")
        return str(ips[0])

    def ssh_port(self) -> int:
        info = self.service_info()
        return int(info.get("ssh_port") or info.get("sshPort") or 22)

    def restart(self) -> dict:
        return self._call("restart")


def _selftest() -> int:
    """离线自测：只验证不触网的纯逻辑（注册表 / Ubuntu 选型 / NotSupported）。"""
    assert "kiwivm" in available(), available()
    p = get_provider("kiwivm", veid="123", api_key="k")
    assert isinstance(p, KiwiVMProvider)
    assert p.can_create is False
    # Ubuntu 选型：应优先 24.04 x86_64
    got = p.pick_ubuntu(
        ["debian-12-x86_64", "ubuntu-22.04-x86_64", "ubuntu-24.04-x86_64", "centos-7-x86_64"]
    )
    assert got == "ubuntu-24.04-x86_64", got
    # 退化：无 arch 标记时仍能命中
    assert p.pick_ubuntu(["ubuntu-22.04"]) == "ubuntu-22.04"
    # create_instance 必须诚实抛 NotSupported 且带返佣链接
    try:
        p.create_instance()
        raise AssertionError("create_instance 应抛 NotSupported")
    except NotSupported as exc:
        assert "aff=81547" in str(exc), exc
    # 未知厂商
    try:
        get_provider("nope")
        raise AssertionError("未知厂商应抛 ProviderError")
    except ProviderError:
        pass

    _selftest_kiwivm_parsing()
    print("providers selftest: OK")
    return 0


def _selftest_kiwivm_parsing() -> None:
    """用模拟 KiwiVM 响应（fixture）测字段解析，不触网。覆盖字段名变体与缺字段报错。

    待真号到手时，只需确认真实响应里这些字段名是否与 fixture 一致即可投产。
    """
    # —— 标准命名 ——
    p = get_provider("kiwivm", veid="1", api_key="k")
    fixtures = {
        "getServiceInfo": {"ip_addresses": ["203.0.113.10"], "ssh_port": 29168, "hostname": "vps"},
        "getAvailableOS": {"templates": [
            "centos-7-x86_64", "debian-12-x86_64",
            "ubuntu-22.04-x86_64", "ubuntu-24.04-x86_64",
        ]},
        "reinstallOS": {"error": 0, "rootpassword": "S3cretTmpPwd"},
    }
    p._call = lambda action, **kw: fixtures[action]  # type: ignore[method-assign]
    assert p.public_ip() == "203.0.113.10"
    assert p.ssh_port() == 29168
    assert p.pick_ubuntu(p.available_os()) == "ubuntu-24.04-x86_64"
    assert p.reinstall_os("ubuntu-24.04-x86_64") == "S3cretTmpPwd"

    # —— 驼峰命名变体 + 缺 ssh_port 退化为 22 + password 别名 ——
    p2 = get_provider("kiwivm", veid="1", api_key="k")
    fx2 = {
        "getServiceInfo": {"ipAddresses": ["198.51.100.20"]},  # 无 ssh_port
        "reinstallOS": {"error": 0, "password": "AltPwd"},
    }
    p2._call = lambda action, **kw: fx2[action]  # type: ignore[method-assign]
    assert p2.public_ip() == "198.51.100.20"
    assert p2.ssh_port() == 22
    assert p2.reinstall_os("x") == "AltPwd"

    # —— reinstallOS 未返回密码 → 必须报错（不能静默当成功）——
    p3 = get_provider("kiwivm", veid="1", api_key="k")
    p3._call = lambda action, **kw: {"error": 0}  # type: ignore[method-assign]
    try:
        p3.reinstall_os("x")
        raise AssertionError("缺 root 密码应抛 ProviderError")
    except ProviderError as exc:
        assert "root 密码" in str(exc), exc

    # —— API 返回 error!=0 → _call 判错分支应抛 ProviderError 带 message（覆盖取数层，不触网）——
    p4 = get_provider("kiwivm", veid="1", api_key="k")
    p4._fetch_json = lambda action, **kw: {"error": 1, "message": "Invalid API credentials"}  # type: ignore[method-assign]
    try:
        p4._call("getServiceInfo")
        raise AssertionError("error!=0 应抛 ProviderError")
    except ProviderError as exc:
        assert "Invalid API credentials" in str(exc), exc


if __name__ == "__main__":
    import sys

    raise SystemExit(_selftest() if "--selftest" in sys.argv else 0)


@register("kuroit")
class KuroitProvider(Provider):
    """Kuroit 驱动 —— 该厂商**没有任何公开 API**,只有网页控制台。

    所以这个驱动刻意只实现"已有机器"的那一半:操作者先在 Kuroit 控制台里
    自行把系统重装成 Debian 12 / Ubuntu 22.04,拿到 IP、SSH 端口与 root 密码,
    再回填给面板,由面板 SSH 进去跑部署脚本。

    为什么不做成"看起来能自动":Kuroit 无从 API 触发重装,任何自动化都是假的。
    与其让人点了「开始部署」再在某处失败,不如在这里直接说清楚下一步该做什么 ——
    NZL-AKL-A1 就是这么部署的。

    凭据只在本次请求的内存里,不落库(与 KiwiVM 驱动一致)。
    """

    can_create = False

    def __init__(self, *, ip: str = "", ssh_port: int = 22, password: str = "", **_):
        if not ip:
            raise ProviderError("Kuroit 需要提供服务器 IP —— 它没有可查询 IP 的 API")
        self._ip = str(ip).strip()
        self._port = int(ssh_port or 22)
        self._password = password or ""

    def service_info(self) -> dict:
        # 没有 API 可查,只能回报操作者填进来的那些
        return {"provider": "kuroit", "ip": self._ip, "ssh_port": self._port,
                "note": "Kuroit 无 API,信息来自操作者填写"}

    def available_os(self) -> list[str]:
        raise NotSupported(
            "Kuroit 没有 API,系统模板列表请在其网页控制台查看")

    def reinstall_os(self, template: str) -> str:
        raise NotSupported(
            "Kuroit 无法通过 API 重装。请先在 Kuroit 网页控制台把系统重装为 "
            "Debian 12(或 Ubuntu 22.04),记下重装后的 root 密码,再回填到面板 —— "
            "面板会 SSH 进去完成 Xray/REALITY 部署。")

    def public_ip(self) -> str:
        return self._ip

    def ssh_port(self) -> int:
        return self._port

    def root_password(self) -> str:
        """供部署流程取用的 root 密码(操作者从控制台重装后拿到,瞬时值)。"""
        if not self._password:
            raise ProviderError("Kuroit 需要提供重装后的 root 密码")
        return self._password

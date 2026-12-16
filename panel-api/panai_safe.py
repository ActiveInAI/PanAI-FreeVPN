#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""处置总开关:标记文件在,面板只采集和展示,不处置、不改节点。

节点上的启动守卫钉住了 nft 规则集(inet panai_gate 的 node4/block4/throttle4/
slow4 等集合的成员)、Xray 配置文件和账号清单。面板改了其中任何一样,下一次
Xray 重启就会被守卫拒绝。所以这个开关关掉的是**所有**对节点、对外的写:
防火墙下发、封号、踢线、限速、节点账号同步、订阅发布、对外通知、HTTP 写接口。

标记不在时,任何行为都与没有本模块时完全一致。

仍然允许的:读本机状态文件、写面板本机状态文件(采集历史、流量累计、
告警日志等)、只读地 SSH 查询节点。
"""
import os
import contextvars
import threading
from contextlib import contextmanager
from pathlib import Path

MARKER = Path('/etc/panai-panel/ENFORCEMENT_OFF')
_manual = contextvars.ContextVar('panel_manual_request', default=False)
_lock = threading.RLock()


def manual_only():
    return os.path.lexists(MARKER.with_name('MANUAL_ONLY'))


@contextmanager
def manual_request():
    """Limit manual write authority to one authenticated request in this context."""
    with _lock:
        token = _manual.set(True)
        try:
            yield
        finally:
            _manual.reset(token)


class Refused(Exception):
    pass


def off(marker=None):
    """标记存在即关。符号链接(哪怕悬空)也算存在。"""
    if marker is not None:
        return os.path.lexists(marker)
    return os.path.lexists(MARKER) or (manual_only() and not _manual.get())


def refuse(what):
    raise Refused(f'{what}: enforcement is off')

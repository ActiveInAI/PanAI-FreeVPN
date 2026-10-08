#!/bin/bash
# Only the verified transaction engine may activate the standby.
set -euo pipefail
[[ ${1:-} =~ ^[0-9a-f]{32}$ ]] && [ "$#" -eq 1 ] || { echo '接管需要唯一的32位事务号。' >&2; exit 64; }
ENGINE=/usr/local/lib/panai-panel/panel-ha-transition.py
[ -f "$ENGINE" ] && [ ! -L "$ENGINE" ] || { echo '安全接管事务尚未安装；拒绝解包冷备或启动备用。' >&2; exit 78; }
exec /usr/bin/python3 "$ENGINE" takeover "$1"

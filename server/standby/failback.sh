#!/bin/bash
# Never resume a primary without a verified peer stop and matching snapshot.
set -euo pipefail
[[ ${1:-} =~ ^[0-9a-f]{32}$ ]] && [ "$#" -eq 1 ] || { echo '回切需要唯一的32位事务号。' >&2; exit 64; }
ENGINE=/usr/local/lib/panai-panel/panel-ha-transition.py
[ -f "$ENGINE" ] && [ ! -L "$ENGINE" ] || { echo '安全回切事务尚未安装；拒绝按时间覆盖数据或清除接管标记。' >&2; exit 78; }
exec /usr/bin/python3 "$ENGINE" failback "$1"

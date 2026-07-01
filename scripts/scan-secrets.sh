#!/usr/bin/env bash
# PanAI-FreeVPN — Xray Reality VPN 运维与全平台接入工具
# Copyright (C) 2026 ActiveInAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
set -euo pipefail

ROOT="${1:-.}"

# 文本类机密:节点链接 / UUID / 私钥口令 / Reality 参数 / 已知真实主机
PATTERN='vless://[0-9a-fA-F]{8}-|vmess://[A-Za-z0-9+/=]{20,}|trojan://[^[:space:]<]+|(^|[^A-Za-z])ss://[^[:space:]<]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|(?i)(privateKey|private_key|password|passwd|token|secret|webhook)[[:space:]]*[:=][[:space:]]*["'\'']?[^"'\''][[:space:]<>{}]+|pbk=[A-Za-z0-9_-]{20,}|sid=[0-9a-fA-F]{4,}|ActiveInAI@gmail|93\.179\.112\.188|185\.239\.69\.219|104\.194\.83\.102|ko\.tw\.cn|nv9lbwry|ketrv5'

EXCLUDES=(--glob '!.git/**' --glob '!THIRD_PARTY_NOTICES.md' --glob '!README.md' --glob '!SECURITY.md' --glob '!scripts/scan-secrets.sh')

fail=0

if rg -n --hidden "${EXCLUDES[@]}" "$PATTERN" "$ROOT"; then
  echo "✗ Potential secret-like TEXT found. Review before publishing." >&2
  fail=1
fi

# 内嵌图片(data:image base64)可携带二维码,绕过文本扫描泄露凭据 —— 一律拒绝。
# 真实二维码请放本地,公开仓库文档不内嵌图片。
if rg -n --hidden "${EXCLUDES[@]}" 'data:image/[a-zA-Z]+;base64,' "$ROOT"; then
  echo "✗ Embedded base64 image found. It may carry QR-encoded credentials that text" >&2
  echo "  scanning cannot see. Remove embedded images from docs (keep real QR local)." >&2
  fail=1
fi

if [[ "$fail" -ne 0 ]]; then
  exit 1
fi

echo "✓ No obvious production secrets or embedded images found."

#!/usr/bin/env bash
# PanAI-Free — Xray Reality VPN 运维与全平台接入工具
# Copyright (C) 2026 ActiveInAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
set -euo pipefail
APP_DIR="${HOME}/.local/share/panai-free"
BIN_DIR="${HOME}/.local/bin"
DESKTOP_DIR="${HOME}/.local/share/applications"
AUTOSTART_DIR="${HOME}/.config/autostart"
mkdir -p "$APP_DIR" "$BIN_DIR" "$DESKTOP_DIR" "$AUTOSTART_DIR"
cp src/*.py "$APP_DIR/"
cp web/webrtc-check.html "$APP_DIR/"
cp examples/mode.example.json "$APP_DIR/mode.json"
if [ ! -f "$APP_DIR/nodes.json" ]; then
  cp examples/nodes.example.json "$APP_DIR/nodes.json"
fi
cp bin/vpn-mode "$BIN_DIR/vpn-mode"
cp bin/vpn-status "$BIN_DIR/vpn-status"
chmod +x "$APP_DIR"/*.py "$BIN_DIR/vpn-mode" "$BIN_DIR/vpn-status"
sed "s#\${HOME}#$HOME#g" desktop/panai-free-tray.desktop > "$DESKTOP_DIR/panai-free-tray.desktop"
cp "$DESKTOP_DIR/panai-free-tray.desktop" "$AUTOSTART_DIR/panai-free-tray.desktop"
echo "PanAI-Free user files installed. Configure Xray/sing-box system services separately."

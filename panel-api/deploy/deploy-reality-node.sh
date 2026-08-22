#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — Xray Reality VPN 运维与全平台接入工具
# Copyright (C) 2021 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
###############################################################################
# PanAI-FreeVPN · VLESS + Reality 服务端一键部署
# 目标: 全新 Ubuntu 22.04/24.04 KVM VPS
# 产出: 安装 Xray-core, 运行时生成节点凭据, 启动服务, 打印 vless:// 链接
# 约定: SNI=www.microsoft.com · flow=xtls-rprx-vision · fp=chrome
#
# 本脚本不含任何硬编码机密:UUID / Reality 密钥对 / shortId 均在运行时生成,
# 仅打印到标准输出。请勿把产出的 vless 链接 / 私钥提交到公开仓库。
###############################################################################
set -euo pipefail

# ── 可调变量 ─────────────────────────────────────────────
SNI="${SNI:-www.microsoft.com}"          # Reality 伪装域名(必须真实可达 443)
PORT="${PORT:-443}"                        # 入站端口
NODE_LABEL="${NODE_LABEL:-REGION-CITY-A1}" # 节点代码,仅用于打印,例 USA-LAX-A1
# ─────────────────────────────────────────────────────────

C_G='\033[0;32m'; C_C='\033[0;36m'; C_N='\033[0m'
log(){ echo -e "${C_C}[*]${C_N} $*"; }
ok(){ echo -e "${C_G}[✓]${C_N} $*"; }

[[ $EUID -eq 0 ]] || { echo "请用 root 运行: sudo bash $0"; exit 1; }

PUBLIC_IP="$(curl -fsS --max-time 8 https://api.ipify.org || curl -fsS --max-time 8 https://ifconfig.me)"
[[ -n "$PUBLIC_IP" ]] || { echo "无法获取公网 IP"; exit 1; }
ok "公网 IP: $PUBLIC_IP"

# ── 1. BBR + 转发内核参数 ───────────────────────────────
log "优化内核参数 (BBR)..."
cat > /etc/sysctl.d/99-archi-reality.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.ip_forward=1
net.core.rmem_max=67108864
net.core.wmem_max=67108864
EOF
sysctl -q -p /etc/sysctl.d/99-archi-reality.conf || true
ok "BBR 已启用: $(sysctl -n net.ipv4.tcp_congestion_control)"

# ── 2. 安装 Xray-core ───────────────────────────────────
if ! command -v xray >/dev/null 2>&1; then
  log "安装 Xray-core (官方脚本)..."
  bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
fi
XRAY_BIN="$(command -v xray)"
ok "Xray: $($XRAY_BIN version | head -1)"

# ── 3. 生成凭据 ─────────────────────────────────────────
log "生成 UUID / Reality 密钥对 / shortId..."
UUID="$($XRAY_BIN uuid)"
KP="$($XRAY_BIN x25519)"
PRIV="$(echo "$KP" | awk -F': ' '/Private/{print $2}')"
PUB="$(echo "$KP"  | awk -F': ' '/Public/{print $2}')"
# 兼容新版字段名 (PrivateKey/Password)
[[ -z "$PRIV" ]] && PRIV="$(echo "$KP" | awk -F': ' '/PrivateKey|Password/{print $2; exit}')"
[[ -z "$PUB"  ]] && PUB="$(echo "$KP"  | awk -F': ' '/Public/{print $2; exit}')"
SHORTID="$(openssl rand -hex 8)"
ok "凭据已生成 (UUID / shortId)"

# ── 4. 写入服务端配置 ───────────────────────────────────
log "写入 /usr/local/etc/xray/config.json ..."
mkdir -p /usr/local/etc/xray
cat > /usr/local/etc/xray/config.json <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": ${PORT},
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "${UUID}", "flow": "xtls-rprx-vision" }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "${SNI}:443",
          "xver": 0,
          "serverNames": [ "${SNI}" ],
          "privateKey": "${PRIV}",
          "shortIds": [ "${SHORTID}" ]
        }
      },
      "sniffing": { "enabled": true, "destOverride": [ "http", "tls", "quic" ] }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "block" }
  ]
}
EOF

# ── 5. 校验 + 启动 ──────────────────────────────────────
log "校验配置..."
$XRAY_BIN run -test -c /usr/local/etc/xray/config.json
systemctl enable --now xray
systemctl restart xray
sleep 2
systemctl is-active --quiet xray && ok "Xray 服务运行中" || { echo "Xray 启动失败"; journalctl -u xray --no-pager | tail -20; exit 1; }

# ── 6. 防火墙放行 ───────────────────────────────────────
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow ${PORT}/tcp >/dev/null && ok "ufw 放行 ${PORT}/tcp"
fi
iptables -C INPUT -p tcp --dport ${PORT} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport ${PORT} -j ACCEPT 2>/dev/null || true

# ── 7. 产出 vless 链接(仅打印,勿提交公开仓库)─────────
VLESS="vless://${UUID}@${PUBLIC_IP}:${PORT}?type=tcp&security=reality&pbk=${PUB}&sid=${SHORTID}&sni=${SNI}&fp=chrome&flow=xtls-rprx-vision&encryption=none#${NODE_LABEL}"

echo
echo -e "${C_G}════════════════ 部署完成 · 客户端导入信息 ════════════════${C_N}"
cat <<EOF

  节点      : ${NODE_LABEL}
  地址      : ${PUBLIC_IP}:${PORT}
  SNI       : ${SNI}    flow: xtls-rprx-vision    fp: chrome

  ── vless:// 链接(复制给客户端注册;请勿提交公开仓库)──
${VLESS}
EOF
echo -e "${C_G}═══════════════════════════════════════════════════════════${C_N}"

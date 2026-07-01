#!/usr/bin/env bash
# PanAI-FreeVPN · 规则集(.srs)定期刷新
# 拉 sing-box 官方最新 geosite/geoip 规则集 -> 持久源 + /etc -> 若 TUN 在跑则重启生效。
# 设计:校验通过才覆盖(坏文件绝不落地);透明直连优先,失败回退本地 10809 代理。
# 由 panai-freevpn-rulesets.service(systemd 系统 timer,每周)调用;也可手动 sudo 运行。
set -u

SRC="/home/insome/.local/share/panai-freevpn/rule-set"
ETC="/etc/sing-box/rule-set"
TUN_SVC="panai-freevpn-xray-tun.service"
BASE_GEOSITE="https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set"
BASE_GEOIP="https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set"

declare -A URLS=(
  ["geosite-cn.srs"]="$BASE_GEOSITE/geosite-cn.srs"
  ["geosite-geolocation-!cn.srs"]="$BASE_GEOSITE/geosite-geolocation-!cn.srs"
  ["geoip-cn.srs"]="$BASE_GEOIP/geoip-cn.srs"
)

log() { echo "[$(date '+%F %T')] $*"; }

# 透明(走 TUN)优先;失败回退本机 xray http 代理 10809
fetch() {
  local url="$1" out="$2"
  curl -fsSL --max-time 90 --noproxy '*' -o "$out" "$url" && return 0
  log "  透明直连失败,回退 10809 代理: $url"
  curl -fsSL --max-time 90 -x http://127.0.0.1:10809 -o "$out" "$url"
}

valid_srs() {
  local f="$1"
  [ -s "$f" ] || return 1
  [ "$(head -c3 "$f")" = "SRS" ] || return 1
  sing-box rule-set decompile "$f" -o /dev/null 2>/dev/null
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$SRC" "$ETC"

ok=1
for name in "${!URLS[@]}"; do
  if fetch "${URLS[$name]}" "$TMP/$name" && valid_srs "$TMP/$name"; then
    log "✅ $name 拉取+校验通过 ($(stat -c%s "$TMP/$name")B)"
  else
    log "❌ $name 失败或校验不过,本轮放弃覆盖(保留旧规则集)"
    ok=0
  fi
done

if [ "$ok" != 1 ]; then
  log "存在失败项,不做任何覆盖。退出。"
  exit 1
fi

changed=0
for name in "${!URLS[@]}"; do
  if ! cmp -s "$TMP/$name" "$SRC/$name" 2>/dev/null; then changed=1; fi
  install -m 0644 "$TMP/$name" "$SRC/$name"
  install -m 0644 "$TMP/$name" "$ETC/$name"
done

if [ "$changed" = 0 ]; then
  log "规则集已是最新,无变化。"
  exit 0
fi

log "规则集已更新到 $SRC 与 $ETC。"
if systemctl is-active --quiet "$TUN_SVC"; then
  log "TUN 在运行,重启 $TUN_SVC 使新规则生效..."
  systemctl restart "$TUN_SVC" && log "✅ 已重启。" || log "⚠️ 重启失败,请检查。"
else
  log "TUN 未运行,新规则将在下次启动时加载。"
fi
log "完成。"

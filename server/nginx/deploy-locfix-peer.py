"""在非 A1 节点上把 /loc/ 反代回 A1。

sub.vpn-origin.example 轮询解析到全部节点,客户点开位置验证链接会落到随机一台。
面板只在 A1,所以其余节点必须把 /loc/ 透明转回 A1,否则成功率只有 1/N。
"""
import pathlib
import sys

A1 = "192.0.2.231"
SUB = pathlib.Path("/etc/nginx/conf.d/panai-sub.conf")
GUARD = pathlib.Path("/etc/nginx/conf.d/panai-sub-guard.conf")

# ── 1. 订阅白名单豁免 /loc/ ──────────────────────────────────────────
g = GUARD.read_text(encoding="utf-8")
g_old = '''map "$panai_ua_ok$panai_internal" $panai_sub_allow {
    default 1;
    "00" 0;
}'''
if "$panai_loc" in g:
    print("  guard: 已豁免,跳过")
elif g_old in g:
    g_new = '''# 位置验证页(/loc/…)豁免。白名单是给**订阅文件**设的:只放行 Xray 系 UA
# 与节点自身 IP,浏览器一律 404。而位置验证页只能由客户用浏览器打开 ——
# 不豁免的话客户点开链接拿到的是 404,且看不出原因。
map $uri $panai_loc {
    default 0;
    "~^/loc/" 1;
}

# 三位判据:命中其一即放行。订阅路径的拦截逻辑与原来**完全一致** ——
# panai_loc 对非 /loc/ 路径恒为 0,于是 "000" 仍是唯一被拦的组合。
map "$panai_ua_ok$panai_internal$panai_loc" $panai_sub_allow {
    default 1;
    "000" 0;
}'''
    GUARD.write_text(g.replace(g_old, g_new, 1), encoding="utf-8")
    print("  guard: 已加 /loc/ 豁免")
else:
    sys.exit("  guard: 锚点没找到,未改动 —— 请人工检查")

# ── 2. /loc/ 反代回 A1 ───────────────────────────────────────────────
s = SUB.read_text(encoding="utf-8")
anchor = "  location / { try_files $uri =404; }"
if "/loc/" in s and "proxy_pass" in s:
    print("  sub:   已配置,跳过")
elif anchor in s:
    block = anchor + """

  # ── 位置验证(GNSS 签到):本机没有面板,透明转回 A1 ──────────────────
  # **必须写字面 IP,不能写 sub.vpn-origin.example** —— 那个域名轮询解析到全部节点,
  # 写域名会有一定概率转回自己,形成无限回环。
  location /loc/ {
    proxy_pass https://%(a1)s:2096;
    proxy_set_header Host              sub.vpn-origin.example;   # 与 A1 证书/server_name 匹配
    # XFF 链会变成「客户IP, 本节点IP」,A1 的面板取第一段,拿到的仍是客户真实 IP
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;

    # 回源是公网,证书要真的验 —— A1 用的是 Let's Encrypt 正式证书
    proxy_ssl_server_name on;
    proxy_ssl_name sub.vpn-origin.example;
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_ssl_verify_depth 3;

    client_max_body_size 8k;          # 正常上报不到 200 字节
    # 422 = 拿到坐标但精度不够、链接还能用。必须原样透传,否则客户只看到
    # 一句没有指导意义的 Error,然后放弃。
    proxy_intercept_errors off;
    add_header Cache-Control "no-store" always;
  }""" % {"a1": A1}
    SUB.write_text(s.replace(anchor, block, 1), encoding="utf-8")
    print("  sub:   已加 /loc/ 反代")
else:
    sys.exit("  sub:   锚点没找到,未改动 —— 请人工检查")

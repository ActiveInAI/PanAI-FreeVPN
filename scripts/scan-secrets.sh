#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 入库前的机密扫描
# Copyright (C) 2021 PanAI
#
# 分两级,因为"私有仓库能放什么"和"公开仓库能放什么"根本不是一回事:
#
#   禁止入库(hard)    私钥、真实账号 UUID、节点分享链接、明文口令/令牌、
#                     内嵌 base64 图片(可能藏二维码,文本扫描看不见)
#                     —— 私有仓库也不许有,退出码 1
#
#   公开前处理(soft)  节点 IP、订阅域名、机构邮箱
#                     —— 在私有仓库里是正常的运维事实,只在准备公开时才是问题。
#                     默认只提示,加 --public 才当作失败
#
# 这个分级不是为了放水。原先一份清单一刀切,结果是对当前代码树**永远退出 1**:
# 仓库里到处都是节点 IP,而它们本来就该在。一个永远失败的检查没人会看,
# 真正的泄露反而会淹没在常态告警里 —— 和一个常红的自检是同一种失效。
set -euo pipefail

ROOT="."
PUBLIC=0
for a in "$@"; do
  case "$a" in
    --public) PUBLIC=1 ;;
    *) ROOT="$a" ;;
  esac
done

# ── 禁止入库:任何仓库、任何时候都不该出现 ────────────────────────────────
# 私钥与分享链接:没有合法的占位形态,一律严格拦
HARD='-----BEGIN [A-Z ]*PRIVATE KEY-----|vless://[0-9a-fA-F]{8}-|vmess://[A-Za-z0-9+/=]{20,}|trojan://[^[:space:]<]+|(^|[^A-Za-z])ss://[^[:space:]<]+|pbk=[A-Za-z0-9_-]{20,}|sid=[0-9a-fA-F]{4,}'

# 凭据赋值:必须先滤掉占位值再判断。文档里写 `password: shadow-tls-password`
# 是在说明配置格式,不是泄露 —— 把这种也拦下来,人就会开始给扫描器加例外,
# 例外一多这道闸就废了。真凭据是高熵串,占位值往往复述键名或用 xxxx/example。
CRED='(?i)(privateKey|private_key|password|passwd|api[_-]?key|token|secret|webhook)[[:space:]]*[:=][[:space:]]*["'\'']?[A-Za-z0-9_\-+/]{12,}'
CRED_PLACEHOLDER='(?i)(xxxx|example|changeme|your[_-]|placeholder|<[^>]+>|\$\{|password["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?[a-z-]*password|token["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?[a-z-]*token|secret["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?[a-z-]*secret)'

# 真实账号 UUID。占位 UUID(全零段/示例)不算 —— 测试夹具需要它们,
# 把夹具也拦下来会逼人给扫描器加例外,例外一多这道闸就废了。
UUID='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
UUID_PLACEHOLDER='00000000-0000|11111111-1111|deadbeef|example|xxxxxxxx'

# ── 公开前处理:私有仓库里属正常运维事实 ─────────────────────────────────
SOFT='93\.179\.112\.188|185\.239\.69\.219|104\.194\.83\.102|194\.5\.147\.41|ko\.tw\.cn|ActiveInAI@gmail'

# 排除项一律写成 **/ 开头的匹配:rg 的 glob 是相对于扫描根解析的,
# 写成 'scripts/scan-secrets.sh' 只在 ROOT="." 时命中。用绝对路径调用时
# 它匹配不上,于是扫描器扫到自己那行模式定义(HARD 里含 vless://),
# 报出一条根本不存在的"发现节点分享链接" ——
# 一个结果取决于怎么调用它的安全检查,等于没有检查。
EXCLUDES=(--glob '!**/.git/**' --glob '!**/THIRD_PARTY_NOTICES.md'
          --glob '!**/THIRD-PARTY-NOTICES.md' --glob '!**/README.md'
          --glob '!**/SECURITY.md' --glob '!**/scan-secrets.sh')

fail=0

# 模式一律用 -e 传:HARD 以 "-" 开头,直接当位置参数会被 rg 当成命令行标志,
# rg 报错退出 2 —— 而"有没有匹配"的判断只认退出 0,于是**扫描失败被当成了通过**。
# 安全检查最不该有的就是这种失效方式,所以下面把退出 2 显式当作失败。
scan() {                       # scan <说明> <模式...>
  local what="$1"; shift
  local rc=0
  rg -n --hidden "${EXCLUDES[@]}" "$@" "$ROOT" || rc=$?
  case "$rc" in
    0) echo "✗ $what" >&2; fail=1 ;;
    1) ;;                      # 无匹配
    *) echo "✗ 扫描器自身出错(rg 退出 $rc),按失败处理 —— 不确定就不放行" >&2
       fail=1 ;;
  esac
}

echo "── 禁止入库 ──"
scan "发现私钥/节点分享链接/Reality 参数 —— 私有仓库也不允许" -e "$HARD"

# 先滤占位再判断的两类:凭据赋值、真实账号 UUID
filtered() {                   # filtered <模式> <占位模式> <说明>
  local hits
  hits=$(rg -n --hidden "${EXCLUDES[@]}" -e "$1" "$ROOT" 2>/dev/null \
         | rg -v -e "$2" || true)
  if [[ -n "$hits" ]]; then
    echo "$hits"
    echo "✗ $3" >&2
    fail=1
  fi
}

filtered "$CRED" "$CRED_PLACEHOLDER" "发现明文凭据赋值(占位值已排除)"
filtered "$UUID" "$UUID_PLACEHOLDER" "发现疑似真实账号 UUID(占位 UUID 已排除)"

# 内嵌图片可携带二维码,绕过文本扫描泄露凭据 —— 一律拒绝。
# 判据认的是**真实载荷**(逗号后紧跟长 base64),不是 data URI 这个字面前缀 ——
# 否则生成器里拼这个前缀的那行源码也会被当成藏了图片。
# 这样比原判据更严:一张二维码 PNG 是几千个 base64 字符,远超阈值,
# 而"提到 data:image"永远不会有 96 个连续 base64 字符跟在后面。
scan "发现内嵌 base64 图片:可能藏有二维码,文本扫描看不见" \
     -e 'data:image/[a-zA-Z]+;base64,[A-Za-z0-9+/]{96}'
[[ "$fail" -eq 0 ]] && echo "✓ 未发现禁止入库的内容"

echo
echo "── 公开前需处理(私有仓库可接受) ──"
soft_hits=$(rg -c --hidden "${EXCLUDES[@]}" "$SOFT" "$ROOT" 2>/dev/null | wc -l || true)
if [[ "$soft_hits" -gt 0 ]]; then
  rg -n --hidden "${EXCLUDES[@]}" "$SOFT" "$ROOT" 2>/dev/null | head -20
  echo "  …共 $soft_hits 个文件含节点 IP / 订阅域名"
  if [[ "$PUBLIC" -eq 1 ]]; then
    echo "✗ --public 模式:这些必须先参数化再公开" >&2
    fail=1
  else
    echo "  (私有仓库,仅提示。准备公开时用 --public 复扫)"
  fi
else
  echo "✓ 无"
fi

exit "$fail"

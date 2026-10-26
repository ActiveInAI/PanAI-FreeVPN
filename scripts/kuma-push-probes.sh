#!/bin/bash
# 每分钟探测；VPN显式上报状态，单个IP查询站失败会用独立站点复核。
# 目标表 ~/.config/archgpt/kuma-push.env（600，每行：推送令牌<TAB>检查<TAB>名称）。检查支持：
#   ping:<ip>                                  ICMP
#   <https-url>                                裸 URL，2xx/3xx 即算通
#   resolve|<host>|<ip>|<url>                  --resolve host:443:ip 再取 url，2xx/3xx（公网产品经指定出口测试，W5）
#   resolvekw|<host>|<ip>|<url>|<keyword>       同上 + 响应体含 keyword 才算通
#   httpkw|<url>|<keyword>                      裸 URL + keyword（同机网关等不需要 --resolve 的场景）
#   wgssh|<vps-ip>                              经 root@<vps-ip>（ssh 已有 known_hosts/密钥）查 `wg show all latest-handshakes`，
#                                               取 wg-s1 接口最新握手，< 180s 算通（W5 WireGuard 新鲜度，无需 S1 root）
#   relaylog|<vps-ip>|<logpath>|<window_sec>|<max_new>   经 root@<vps-ip> 数 <logpath> 总行数，与 <window_sec> 秒前的
#                                               采样比较，新增行数 > <max_new> 才算不通（IAD 中继兜底日志——命中说明
#                                               WG 隧道又断了、流量正悄悄回落到 LAX，网页级探活测不出这个，见 W1 收尾）
# 反向心跳兜底：Kuma 在 S4 上，S4/Kuma 整体不可达时 Kuma 自己发不出告警 → 连续 3 分钟连不上 Kuma 就直接经 archgpt-alert 发飞书，恢复时再发一条。
set -u
umask 077
exec 9>"$HOME/.local/state/archgpt-kuma-push.lock"
flock -n 9 || exit 0
KUMA="${KUMA_URL:-https://status.in.arch-gpt.com}"
RES=()
if [ -n "${KUMA_RESOLVE_ENTRY:-}" ]; then
  RES=(--resolve "$KUMA_RESOLVE_ENTRY")
elif [ "$KUMA" = https://status.in.arch-gpt.com ]; then
  # This private sink's verified address is stable. Keep URL/SNI unchanged,
  # but bypass office DNS stalls for monitoring delivery and its backstop.
  RES=(--resolve status.in.arch-gpt.com:443:10.200.0.24)
fi
ST="$HOME/.local/state/archgpt-kuma-push"; mkdir -p "$ST"; chmod 700 "$ST"
rm -f "$ST/push-delivery-failed"

publish_heartbeat() {
  local push_rc result
  if [ "${KUMA_PUSH_TRANSPORT:-https}" = ssh ]; then
    if [ -f "$ST/push-auth-blocked" ]; then
      touch "$ST/push-delivery-failed"
      http=000; printf '%s push_transport=ssh outcome=authentication_blocked; no retry\n' "$name"
      return
    fi
    # Authentication data is stdin, never an argument or diagnostic. One write
    # attempt only: no fallback/replay when the side-effect outcome is unknown.
    local node_script='let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>{const a=s.split("\n");if(a.length<4||!/^[-A-Za-z0-9_]+$/.test(a[0])||! /^[0-9]+$/.test(a[3])||! /^(up|down)$/.test(a[1]))process.exit(2);const q=new URLSearchParams({status:a[1],msg:a[2],ping:a[3]});const r=require("http").get("http://127.0.0.1:3001/api/push/"+a[0]+"?"+q,x=>{let b="";x.on("data",d=>b+=d);x.on("end",()=>{let ok=false;try{ok=JSON.parse(b).ok===true}catch(e){};process.stdout.write(String(x.statusCode));if(x.statusCode!==200||!ok)process.exitCode=1})});r.setTimeout(8000,()=>{r.destroy();process.exitCode=3});r.on("error",()=>{process.stdout.write("000");process.exitCode=3})})'
    local push_errors
    push_errors=$(mktemp "$ST/push-error.XXXXXX") || { touch "$ST/push-delivery-failed"; http=000; return; }
    local extra_ssh=()
    if [ "${KUMA_PUSH_SSH_JUMP:-}" = s1 ]; then
      extra_ssh=(-o "UserKnownHostsFile=$ST/kuma-host-pins"
        -o "ProxyCommand=ssh -F $HOME/.ssh/config -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$ST/kuma-host-pins -W %h:%p archgpt@10.120.0.102")
    fi
    result=$(printf '%s\n%s\n%s\n%s\n' "$tok" "$status" "$msg" "$ms" | timeout 15 ssh -F "$HOME/.ssh/config" "${extra_ssh[@]}" \
      -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes truenas_admin@10.121.0.14 \
      "sudo -n docker exec -i ix-uptime-kuma-uptime-kuma-1 node -e '$node_script'" 2>"$push_errors"); push_rc=$?
    if grep -Eq 'Permission denied|Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|a password is required' "$push_errors"; then
      touch "$ST/push-auth-blocked"
    fi
    rm -f "$push_errors"
    http=${result:-000}
    printf '%s push_transport=ssh push_rc=%s push_http=%s\n' "$name" "$push_rc" "$http"
  else
    local attempt tcp tls total dns pre connections
    for attempt in 1 2; do
      result=$(printf 'url = "%s"\n' "$KUMA/api/push/$tok?status=$status&msg=$msg&ping=$ms" | curl -sk --noproxy '*' "${RES[@]}" --connect-timeout 4 --max-time 8 -o /dev/null -w '%{http_code} %{time_connect} %{time_appconnect} %{time_total} %{time_namelookup} %{time_pretransfer} %{num_connects}' --config -); push_rc=$?
      read -r http tcp tls total dns pre connections <<< "$result"
      http=${http:-000}
      printf '%s push_transport=https push_rc=%s push_http=%s attempt=%s connect_tls_total=%s %s %s dns=%s pretransfer=%s connections=%s\n' "$name" "$push_rc" "$http" "$attempt" "${tcp:-unknown}" "${tls:-unknown}" "${total:-unknown}" "${dns:-unknown}" "${pre:-unknown}" "${connections:-unknown}"
      # Retry only a timeout before any TCP connection or request preparation.
      # Connected/read timeouts have an unknown write outcome and are never replayed.
      if [ "$attempt" = 1 ] && [ "$push_rc" = 28 ] && [ "$http" = 000 ] &&
         [[ "${tcp:-}" =~ ^0([.]0+)?$ && "${tls:-}" =~ ^0([.]0+)?$ && "${pre:-}" =~ ^0([.]0+)?$ ]] &&
         [ "${connections:-}" = 0 ]; then
        printf '%s outcome=not_connected retry_once\n' "$name"
        continue
      fi
      break
    done
  fi
  if [ "$push_rc" -ne 0 ] || [ "$http" != 200 ]; then
    touch "$ST/push-delivery-failed"
    printf '%s outcome=push_delivery_unconfirmed probe_rc=%s; no automatic replay\n' "$name" "$ok"
  fi
}

monitor_read() {
  local target=$1 operation=$2 command
  local -a args=(-F "$HOME/.ssh/config" -o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=yes)
  case "$operation" in
    wg) command='wg show all latest-handshakes' ;;
    relay)
      command="python3 -c 'import os,stat; f=os.open(\"/var/log/nginx/archgpt-iad-relay.log\",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK); s=os.fstat(f); assert stat.S_ISREG(s.st_mode) and s.st_size<=16777216; d=os.read(f,16777217); assert len(d)==s.st_size; os.close(f); print(d.count(bytes([10])))'" ;;
    *) return 64 ;;
  esac
  case "$target" in
    93.179.112.188) [ "$operation" = wg ] || return 64 ;;
    45.11.230.84)
      args+=(-o "ProxyCommand=ssh -F $HOME/.ssh/config -o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -W %h:%p root@93.179.112.188") ;;
    *) return 64 ;;
  esac
  timeout 12 ssh "${args[@]}" "root@$target" "$command" </dev/null
}

check_wgssh() {
  local vps=$1 ts now
  if [ "$vps" = 93.179.112.188 ] || [ "$vps" = 45.11.230.84 ]; then
    local attempt raw errors ssh_rc age started elapsed reason
    raw=$(mktemp "$ST/wg-query.XXXXXX") || { probe_msg=wg_observer_setup_failed; return 1; }
    errors=$(mktemp "$ST/wg-error.XXXXXX") || { rm -f "$raw"; probe_msg=wg_observer_setup_failed; return 1; }
    for attempt in 1 2; do
      started=$(date +%s%3N)
      monitor_read "$vps" wg >"$raw" 2>"$errors"; ssh_rc=$?
      elapsed=$(( $(date +%s%3N) - started ))
      if [ "$ssh_rc" = 0 ]; then
        ts=$(awk '$1=="wg-s1" {print $3}' "$raw")
        if ! [[ "$ts" =~ ^[0-9]+$ ]]; then reason=wg_observer_invalid_peer_data
        else
          now=$(date +%s); age=$((now - ts))
          printf '%s attempt=%s ssh_rc=0 handshake_age=%s elapsed_ms=%s\n' "$name" "$attempt" "$age" "$elapsed"
          if [ "$ts" -gt 0 ] && [ "$age" -ge 0 ] && [ "$age" -lt 180 ]; then
            rm -f "$raw" "$errors"; probe_msg=OK; return 0
          fi
          reason=wg_handshake_stale
        fi
      elif grep -Eq 'Permission denied|Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED' "$errors"; then
        reason=wg_observer_auth_failed
      elif [ "$ssh_rc" = 124 ] || grep -Eq 'Connection timed out|Connection refused|Connection reset|Network is unreachable' "$errors"; then
        reason=wg_observer_transport_failed
      else reason=wg_observer_command_failed; fi
      printf '%s attempt=%s ssh_rc=%s reason=%s elapsed_ms=%s\n' "$name" "$attempt" "$ssh_rc" "$reason" "$elapsed"
      probe_msg=$reason
      if [ "$attempt" = 1 ] && [ "$reason" = wg_observer_transport_failed ]; then continue; fi
      break
    done
    rm -f "$raw" "$errors"; return 1
  fi
  # ssh 必须 </dev/null：不然它会吃掉外层 while-read 循环共用的 fd0（kuma-push.env 本身），
  # 导致这一行之后的所有目标从此再也读不到（今天真实踩过：IAD 握手/中继日志两项因此一直没在自动周期推送）
  ts=$(timeout 12 ssh -o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=yes "root@$vps" \
       "wg show all latest-handshakes" </dev/null 2>/dev/null | awk '$1=="wg-s1"{print $3}')
  [ -n "${ts:-}" ] || return 1
  now=$(date +%s)
  [ $((now - ts)) -lt 180 ]
}

check_relaylog() {
  local vps=$1 path=$2 window=$3 maxnew=$4 tok=$5
  local sf="$ST/relaylog-$tok" cnt now old_cnt previous_cnt new_lines errors ssh_rc
  if [ "$vps" != 45.11.230.84 ] || [ "$path" != /var/log/nginx/archgpt-iad-relay.log ] ||
     ! [[ "$window" =~ ^[0-9]+$ && "$maxnew" =~ ^[0-9]+$ ]]; then
    probe_msg=relay_observer_invalid_target; return 1
  fi
  errors=$(mktemp "$ST/relay-error.XXXXXX") || { probe_msg=relay_observer_setup_failed; return 1; }
  cnt=$(monitor_read "$vps" relay 2>"$errors"); ssh_rc=$?
  if [ "$ssh_rc" != 0 ]; then
    probe_msg=relay_observer_command_failed
    if grep -Eq 'Permission denied|Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED' "$errors"; then
      probe_msg=relay_observer_auth_failed
    elif [ "$ssh_rc" = 124 ] || grep -Eq 'Connection timed out|Connection refused|Connection reset|Network is unreachable' "$errors"; then
      probe_msg=relay_observer_transport_failed
    fi
    rm -f "$errors"; return 1
  fi
  rm -f "$errors"
  if ! [[ "$cnt" =~ ^[0-9]+$ ]]; then probe_msg=relay_observer_invalid_data; return 1; fi
  now=$(date +%s)
  previous_cnt=$(tail -1 "$sf" 2>/dev/null | awk '{print $2}')
  if [[ "$previous_cnt" =~ ^[0-9]+$ ]] && [ "$cnt" -lt "$previous_cnt" ]; then
    printf '%s %s\n' "$now" "$cnt" > "$sf"
    probe_msg=relay_observer_counter_reset; return 1
  fi
  { [ -f "$sf" ] && awk -v t="$now" -v w="$window" '$1 >= t-w' "$sf"; printf '%s %s\n' "$now" "$cnt"; } > "$sf.tmp"
  mv "$sf.tmp" "$sf"
  old_cnt=$(head -1 "$sf" | awk '{print $2}')
  if [ "$cnt" -lt "$old_cnt" ]; then
    printf '%s %s\n' "$now" "$cnt" > "$sf"
    probe_msg=relay_observer_counter_reset; return 1
  fi
  new_lines=$(( cnt - old_cnt ))
  if [ "$new_lines" -gt "$maxnew" ]; then probe_msg=relay_threshold_exceeded; return 1; fi
  probe_msg=OK; return 0
}

check_iad_website() {
  local tmp metrics curl_rc http_code
  case "$host|$url|${kw:-}" in
    'arch-gpt.com|https://arch-gpt.com/|') ;;
    'app.arch-gpt.com|https://app.arch-gpt.com/|筑智 Arch-GPT') ;;
    'ai.arch-gpt.com|https://ai.arch-gpt.com/api/auth/status|"success":true') ;;
    *) ok=1; probe_msg=site_probe_invalid_target; return ;;
  esac
  tmp=$(mktemp "$ST/iad-health.XXXXXX") || { ok=1; probe_msg=site_probe_setup_failed; return; }
  metrics=$(curl --silent --noproxy '*' --resolve "$host:443:$ip" --connect-timeout 4 --max-time 10 \
    -o "$tmp" -w '%{http_code} %{time_connect} %{time_starttransfer} %{time_total}' "$url"); curl_rc=$?
  http_code=${metrics%% *}
  printf '%s curl_rc=%s http=%s connect_ttfb_total=%s\n' "$name" "$curl_rc" "${http_code:-000}" "${metrics#* }"
  ok=1; probe_msg="site_probe_failed_rc${curl_rc}_http${http_code:-000}"
  if [ "$curl_rc" = 0 ] && [[ "$http_code" =~ ^[23][0-9][0-9]$ ]]; then
    if [ -z "${kw:-}" ] || grep -Fq -- "$kw" "$tmp"; then ok=0; probe_msg=OK
    else probe_msg=site_keyword_mismatch; fi
  fi
  rm -f "$tmp"
}

check_api_healthz() {
  local attempt tmp metrics curl_rc http_code
  tmp=$(mktemp "$ST/api-health.XXXXXX") || { ok=1; probe_msg=api_probe_setup_failed; return; }
  ok=1; probe_msg=api_probe_failed
  for attempt in 1 2; do
    metrics=$(curl --silent --noproxy '*' --resolve "$host:443:$ip" --connect-timeout 4 --max-time 10 \
      -o "$tmp" -w '%{http_code} %{time_connect} %{time_starttransfer} %{time_total}' "$url"); curl_rc=$?
    http_code=${metrics%% *}
    printf '%s attempt=%s curl_rc=%s http=%s connect_ttfb_total=%s\n' "$name" "$attempt" "$curl_rc" "$http_code" "${metrics#* }"
    if [ "$curl_rc" -eq 0 ] && [[ "$http_code" =~ ^[23][0-9][0-9]$ ]] && jq -e --arg expected "$kw" '.status == $expected' "$tmp" >/dev/null 2>&1; then
      ok=0; probe_msg=OK; break
    fi
    probe_msg="api_probe_failed_rc${curl_rc}_http${http_code:-000}"
    # Retry only one identified transient GET failure. Auth, certificate and
    # keyword/response validation failures are terminal for this sample.
    if [ "$attempt" = 1 ] && { [[ "$curl_rc" =~ ^(7|28|52|56)$ ]] || { [ "$curl_rc" = 0 ] && [[ "$http_code" =~ ^(502|503|504)$ ]]; }; }; then
      continue
    fi
    break
  done
  rm -f "$tmp"
}

probe_target() {
  local tok=$1 check=$2 name=$3 t0 ms ok code body host ip url kw port expected_ip actual_ip status msg http probe_msg provider rc mismatch=0 report_failure=0
  [ -n "${tok:-}" ] || return
  t0=$(date +%s%3N)
  case "$check" in
    vpn\|*)
      IFS='|' read -r _ port expected_ip <<<"$check"
      ok=1; probe_msg=egress_probe_failed
      for provider in https://api.ipify.org https://checkip.amazonaws.com; do
        actual_ip=$(curl --silent --noproxy '' --socks5-hostname "127.0.0.1:$port" --connect-timeout 6 --max-time 10 "$provider"); rc=$?
        printf '%s provider=%s rc=%s\n' "$name" "${provider#https://}" "$rc"
        if [ "$rc" -eq 0 ] && [[ "$actual_ip" == "$expected_ip" ]]; then
          ok=0; probe_msg=OK; break
        fi
        if [ "$rc" -eq 0 ] && [[ "$actual_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then mismatch=1; fi
      done
      if [ "$ok" -ne 0 ] && [ "$mismatch" -eq 0 ]; then
        code=$(curl --silent --noproxy '' --socks5-hostname "127.0.0.1:$port" --connect-timeout 6 --max-time 10 -o /dev/null -w '%{http_code}' https://www.google.com/generate_204); rc=$?
        if [ "$rc" -eq 0 ] && [ "$code" = 204 ]; then ok=0; probe_msg=HTTPS_OK_IP_CHECK_UNAVAILABLE; fi
      elif [ "$ok" -ne 0 ]; then probe_msg=egress_ip_mismatch; fi ;;
    ping:*)
      ping -c2 -W2 "${check#ping:}" >/dev/null 2>&1; ok=$? ;;
    resolve\|*)
      IFS='|' read -r _ host ip url <<<"$check"
      if [ "$host" = arch-gpt.com ] && [ "$ip" = 45.11.230.84 ]; then
        report_failure=1; kw=''; check_iad_website
      else
        code=$(curl -sk --noproxy '*' --resolve "$host:443:$ip" -m 10 -o /dev/null -w '%{http_code}' "$url")
        [[ "$code" =~ ^[23] ]]; ok=$?
      fi ;;
    resolvekw\|*)
      IFS='|' read -r _ host ip url kw <<<"$check"
      if [ "$host" = api.arch-gpt.com ] && [ "$url" = https://api.arch-gpt.com/healthz ]; then
        report_failure=1
        check_api_healthz
      elif { [ "$host" = app.arch-gpt.com ] || [ "$host" = ai.arch-gpt.com ]; } && [ "$ip" = 45.11.230.84 ]; then
        report_failure=1; check_iad_website
      else
        body=$(curl -sk --noproxy '*' --resolve "$host:443:$ip" -m 10 "$url")
        [[ "$body" == *"$kw"* ]]; ok=$?
      fi ;;
    httpkw\|*)
      IFS='|' read -r _ url kw <<<"$check"
      body=$(curl -sk --noproxy '*' -m 10 "$url")
      [[ "$body" == *"$kw"* ]]; ok=$? ;;
    wgssh\|*)
      IFS='|' read -r _ vps <<<"$check"
      if [ "$vps" = 93.179.112.188 ] || [ "$vps" = 45.11.230.84 ]; then report_failure=1; fi
      check_wgssh "$vps"; ok=$? ;;
    relaylog\|*)
      IFS='|' read -r _ vps path window maxnew <<<"$check"
      report_failure=1
      check_relaylog "$vps" "$path" "$window" "$maxnew" "$tok"; ok=$? ;;
    *)
      code=$(curl -sk --noproxy '*' -m 10 -o /dev/null -w '%{http_code}' "$check"); [[ "$code" =~ ^[23] ]]; ok=$? ;;
  esac
  ms=$(( $(date +%s%3N) - t0 ))
  if [ "$report_failure" = 1 ] && [ "$ok" -ne 0 ]; then printf '%s observer_reason=%s\n' "$name" "$probe_msg"; fi
  if [ "$ok" -eq 0 ] || [[ "$check" == vpn\|* ]] || [ "$report_failure" = 1 ]; then
    status=up; msg=OK
    if [ "$ok" -ne 0 ]; then status=down; msg=egress_probe_failed; fi
    if [[ "$check" == vpn\|* ]] || [ "$report_failure" = 1 ]; then msg=$probe_msg; fi
    # curl 从 stdin 读认证 URL，令牌不会出现在进程参数或日志中。
    publish_heartbeat
    printf '%s check_rc=%s push_http=%s\n' "$name" "$ok" "$http"
  else
    printf '%s check_rc=%s no_push\n' "$name" "$ok"
  fi
}
running=0
while IFS=$'\t' read -r tok check name <&3; do
  [ -n "${tok:-}" ] || continue
  probe_target "$tok" "$check" "$name" &
  running=$((running+1))
  if [ "$running" -ge 4 ]; then wait -n; running=$((running-1)); fi
done 3< "$HOME/.config/archgpt/kuma-push.env"
wait

# 上面用 fd3 读目标表而不是 fd0：任何检查函数里再有 ssh/scp 之类会吃 stdin 的命令，都不会再拖累这个循环
# （今天的教训：wgssh/relaylog 两个新检查类型忘了给 ssh 接 </dev/null，导致它们之后的行全部读不到——两处已单独补，这里再加一层）

if [ "${KUMA_PUSH_TRANSPORT:-https}" = ssh ]; then
  if [ -f "$ST/push-delivery-failed" ]; then code=000; else code=200; fi
else
  code=$(curl -sk --noproxy '*' "${RES[@]}" -m 10 -o /dev/null -w '%{http_code}' "$KUMA/")
fi
fails=$(cat "$ST/fails" 2>/dev/null || echo 0)
if [[ "$code" =~ ^[23] ]]; then
  if [ -f "$ST/alerted" ]; then
    printf '【Arch-GPT 监控】🟢 恢复：Uptime Kuma（S4 %s）重新可达\n时间：%s\n详情：此前连续 %s 分钟不可达，期间 S4 上的监控无法发告警。' "$KUMA" "$(date '+%F %T')" "$fails" | "$HOME/bin/archgpt-alert" >/dev/null && rm -f "$ST/alerted"
  fi
  echo 0 > "$ST/fails"
else
  fails=$((fails+1)); echo "$fails" > "$ST/fails"
  if [ "$fails" -ge 3 ] && [ ! -f "$ST/alerted" ]; then
    printf '【Arch-GPT 监控】🔴 故障：Uptime Kuma（S4 %s）连续 %s 分钟不可达（HTTP %s）\n时间：%s\n详情：S4 或其网关可能宕机/断网；此期间 S4 上的全部监控不会再发告警，请立即检查 S4。' "$KUMA" "$fails" "$code" "$(date '+%F %T')" | "$HOME/bin/archgpt-alert" >/dev/null && touch "$ST/alerted"
  fi
fi
if [ -f "$ST/push-delivery-failed" ]; then exit 1; fi

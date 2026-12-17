#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 运维管理文档生成器
# Copyright (C) 2021 PanAI
"""从生产实时生成运维管理文档(在管理机执行)。

为什么必须是生成器:这份文档是对外分发订阅凭据的依据。手工维护过一版,
里面固化着 82 个账号与"限量号只发布单一节点"这类早已作废的结论 ——
编制现在 229 个、策略也全变了。脱节的凭据文档会直接发错号。

文档头上那句"由生产数据自动生成"要成立,生成器就得在仓库里、能被人再跑一次。
上一版生成器只存在于一次性临时目录中,连同它写死的路径一起失效 ——
那句话当时其实已经是假的。

三类事实的取数方式,不要混:
  编制 / 策略 / 订阅   —— 面板机的 roster.json 与 config.json
  版本 / 证书 / 轮转   —— 逐节点现取(写死的版本号会在升级后立刻变成谎言)
  判据 / 处置          —— config.json 与 alert-settings.json **合并后**的生效值

凭据处理:订阅地址是凭据。只在内存与最终 HTML 中出现,不落中间文件;
产物按 0600 落盘 —— 一份文件里躺着 229 把钥匙。仓库里只放脱敏版。

用法:
    python3 scripts/gen-ops-doc.py                 # 生成到 ~/下载/
    python3 scripts/gen-ops-doc.py --out /path.html
    python3 scripts/gen-ops-doc.py --no-fleet      # 跳过逐节点现取(快,但版本栏标注为未核)
"""
import argparse
import base64
import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    import qrcode
except ImportError:
    sys.exit("✗ 缺少 qrcode:pip install --user --break-system-packages qrcode pillow")

PANEL_IP = os.environ.get("PANAI_PANEL_IP", "192.0.2.231")
PANEL_PORT = os.environ.get("PANAI_PANEL_PORT", "8443")
SSH_DIR = Path.home() / ".ssh"
NODES_SSH = {                       # 节点码 → 私钥名;缺省 id_ed25519
    "USA-LAX-A1": "id_ed25519",
    "NZL-AKL-A1": "freevpn_admin",     # Kuroit 两台用这把
    "USA-IAD-A1": "freevpn_admin",
}
STAMP = time.strftime("%Y-%m-%d %H:%M")

GROUP_ORDER = ["董事长专用", "总经理专用", "CTO专用", "首席专用", "全栈专用", "架构专用",
               "管理专用", "AI专用", "服务器专用", "会议室专用",
               "开发专用", "方案专用", "深化专用", "采购专用", "市场专用",
               "交付专用", "财务专用", "人力专用", "生产专用", "外援专用"]
# 2026-09-07:会议室专用转入不限制组;访客专用改名外援专用。
UNLIMITED = {"董事长专用", "总经理专用", "CTO专用", "首席专用", "全栈专用", "架构专用",
             "管理专用", "AI专用", "服务器专用", "会议室专用"}
# 免记录 = 独任岗里的两个岗,其余一律统计。
NO_RECORD = {"架构专用", "全栈专用"}
# 只是**显示顺序**,不是节点清单 —— 不在其中的节点排到末尾照样出现。
# (曾经被当清单用:node_cap 按它建,于是新加的第五台拿不到配额条目。)
NODE_ORDER = ["USA-LAX-A1", "NZL-AKL-A1", "USA-IAD-A1"]

# 处置分级的生效值取自 config.json 与 alert-settings.json 的合并结果。
# 只读 config.json 会把面板上调过的处置读成原始值 —— 那一栏决定同事明天
# 会不会被踢下线,报错的代价比不报更大。
REMOTE = r'''
import json, os
def load(p, d):
    try:
        with open(p) as f: return json.load(f)
    except Exception: return d
cfg = load("/etc/panai-panel/config.json", {})
roster = load("/etc/panai-panel/roster.json", {})
over = load("/etc/panai-panel/alert-settings.json", {})
alerts = dict(cfg.get("alerts") or {})
for k, v in (over.get("alerts") or over).items():
    if isinstance(v, dict) and isinstance(alerts.get(k), dict):
        m = dict(alerts[k]); m.update(v); alerts[k] = m
    else:
        alerts[k] = v
base = (cfg.get("sub_base") or "").rstrip("/")
out = {"sub_base": base,
       "never_auto_disable": cfg.get("never_auto_disable_groups") or [],
       "nodes": [{k: n.get(k) for k in ("code","label","address","port",
                                        "roster_scope","subscription_scope","provider")}
                 for n in cfg.get("nodes", [])],
       "quota": cfg.get("quota_policy") or {},
       "legacy_quota": bool(cfg.get("node_quota_policies")),
       "no_record": cfg.get("no_traffic_record_groups") or [],
       "netwatch": {k: v for k, v in (alerts.get("network_watch") or {}).items()
                    if k in ("patterns","require","warn_if","action","strikes")},
       "chain": {k: v for k, v in (alerts.get("chain_watch") or {}).items()
                 if k in ("action","strikes","enabled")},
       "exempt": sorted(over.get("exempt_accounts")
                        or alerts.get("exempt_accounts") or []),
       "ban_notify": {"chats": len(((alerts.get("ban_notify") or {}).get("chat_ids")) or []),
                      "dm": len(((alerts.get("ban_notify") or {}).get("dm")) or [])},
       "users": []}
for uid, m in roster.items():
    out["users"].append({"name": m.get("name"), "owner": m.get("owner"),
                         "limit": m.get("usage_limit_GB") or 0,
                         "nodes": m.get("nodes") or [],
                         "blocked": m.get("nodes_blocked") or [],
                         "sub": (base + "/" + m["subid"]) if m.get("subid") else ""})
print(json.dumps(out, ensure_ascii=False))
'''

# 逐节点现取。全部只读,失败不阻断生成 —— 一台取不到就把那格标成"未核",
# 而不是让整份文档生不出来,更不是拿上次的数字冒充这次。
FLEET = r'''
xv=$(/usr/local/bin/xray version 2>/dev/null | head -1 | awk '{print $2}')
# nginx 没装时 `nginx -v 2>&1` 得到的是 "bash: line N: nginx: command not found",
# 原样 sed 之后整句会落进文档表格里 —— 2026-09-17 新节点上就是这么显示的。
# 一份给人看的运维表里出现 shell 报错,既没告诉人发生了什么,也不像是结论。
# 先判在不在,不在就给一个明确的词。
if command -v nginx >/dev/null 2>&1; then
  nv=$(nginx -v 2>&1 | sed 's#.*/##')
else
  nv="未安装"
fi
xs=$(systemctl is-active xray 2>/dev/null)
ns=$(systemctl is-active nginx 2>/dev/null)
ce=$(for p in /etc/panai-cert/fullchain.pem /etc/letsencrypt/live/*/fullchain.pem; do
       [ -f "$p" ] && openssl x509 -enddate -noout -in "$p" 2>/dev/null | cut -d= -f2 && break
     done)
lr=$(ls /etc/logrotate.d/ 2>/dev/null | grep -ci xray)
printf '{"xray":"%s","nginx":"%s","xray_svc":"%s","nginx_svc":"%s","cert":"%s","rotate":%s}\n' \
       "$xv" "$nv" "$xs" "$ns" "$ce" "${lr:-0}"
'''


def ssh(host, key, cmd, timeout=60):
    return subprocess.run(
        ["ssh", "-i", str(SSH_DIR / key), "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=10", f"root@{host}", cmd],
        capture_output=True, text=True, timeout=timeout)


def fetch_panel():
    r = ssh(PANEL_IP, "id_ed25519", "python3 - <<'EOF'\n" + REMOTE + "\nEOF", timeout=120)
    if r.returncode != 0:
        sys.exit("✗ 取生产数据失败:" + (r.stderr or "")[-300:])
    return json.loads(r.stdout)


def fetch_fleet(nodes):
    def one(n):
        key = NODES_SSH.get(n["code"], "id_ed25519")
        try:
            r = ssh(n["address"], key, FLEET, timeout=45)
            return n["code"], json.loads(r.stdout.strip() or "{}")
        except Exception:
            return n["code"], {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        return dict(ex.map(one, nodes))


def esc(s):
    return html.escape(str(s or ""), quote=True)


# ---- 三种可点元素 -------------------------------------------------------
# 地址单击复制;外部链接单击跳转、另给一个复制钮。
# 一个元素不能既跳转又复制 —— 单击只有一个含义,含糊会让人复制到一半跳走。

def addr(text, label=None):
    """地址:单击复制。"""
    return (f'<code class="cp" data-copy="{esc(text)}" '
            f'title="单击复制">{esc(label or text)}</code>')


def link(url, label=None):
    """外部链接:单击跳转,尾随复制钮。"""
    return (f'<a class="ext" href="{esc(url)}" target="_blank" rel="noopener noreferrer">'
            f'{esc(label or url)}</a>'
            f'<button class="cp-btn" data-copy="{esc(url)}" title="复制地址">⧉</button>')


def linkaddr(url, label=None):
    """既是地址又是可打开的入口(如面板):主体复制,另给"打开"。"""
    return (f'<code class="cp" data-copy="{esc(url)}" title="单击复制">{esc(label or url)}</code>'
            f'<a class="ext open" href="{esc(url)}" target="_blank" '
            f'rel="noopener noreferrer">打开 ↗</a>')


CSS = """
:root{--bg:#0d0f14;--panel:#171a22;--panel2:#202430;--text:#f2efe7;--muted:#a8a095;
--line:#303746;--gold:#d5a94f;--green:#75c77a;--red:#e06b5f;--blue:#78a6d9}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.7 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
header{padding:22px 20px;border-bottom:1px solid var(--line);background:var(--panel);
text-align:center}
h1{margin:0;font-size:22px;color:var(--gold)}
.sub{color:var(--muted);font-size:12px;margin-top:6px}
.wrap{display:flex;align-items:flex-start}
nav.toc{position:sticky;top:0;flex:0 0 244px;width:244px;height:100vh;overflow-y:auto;
padding:18px 10px 40px;border-right:1px solid var(--line);background:var(--panel)}
nav.toc .t{font-size:11px;letter-spacing:.14em;color:var(--muted);
padding:0 10px 8px;text-transform:uppercase}
nav.toc a{display:block;padding:5px 10px;border-radius:6px;color:var(--text);
text-decoration:none;font-size:13px;border-left:2px solid transparent}
nav.toc a:hover{background:var(--panel2)}
nav.toc a.sub2{font-size:12px;padding-left:22px;color:var(--muted)}
nav.toc a.active{background:var(--panel2);border-left-color:var(--gold);color:var(--gold)}
nav.toc details{margin:0}
/* summary 本身就是开关。原先里面套了个 <a href="#s-subs">,点击被链接吃掉、
   页面跳转但永远收不起来 —— 一个可点却不响应的控件比没有更让人困惑。 */
nav.toc summary{list-style:none;cursor:pointer;display:flex;align-items:center;
justify-content:space-between;padding:5px 10px;border-radius:6px;font-size:12px;
color:var(--muted);user-select:none}
nav.toc summary:hover{background:var(--panel2);color:var(--gold)}
nav.toc summary::-webkit-details-marker{display:none}
nav.toc summary .caret{transition:transform .15s;font-size:10px}
nav.toc details[open] summary .caret{transform:rotate(180deg)}
nav.toc summary .n{font-size:11px;opacity:.75}
main{flex:1;min-width:0;max-width:1180px;margin:0 auto;padding:20px 22px 60px}
section{margin-bottom:30px;scroll-margin-top:14px}
h2{font-size:17px;color:var(--gold);border-bottom:1px solid var(--line);padding-bottom:7px}
h3{font-size:14px;color:var(--blue);margin:16px 0 8px;scroll-margin-top:14px}
table{width:100%;border-collapse:collapse;font-size:13px;margin:10px 0}
th,td{border:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{background:var(--panel2);color:var(--muted);font-weight:600}
code{background:var(--panel2);padding:1px 6px;border-radius:4px;font-size:12px;color:var(--gold)}
code.cp{cursor:pointer;border:1px solid transparent;transition:border-color .12s,color .12s}
code.cp:hover{border-color:var(--gold)}
code.cp:active{color:var(--green)}
a.ext{color:var(--blue);text-decoration:none;border-bottom:1px dotted rgba(120,166,217,.5);
font-family:"JetBrains Mono",Consolas,monospace;font-size:12px}
a.ext:hover{color:var(--gold);border-bottom-color:var(--gold)}
a.ext.open{margin-left:7px;font-size:11px;font-family:inherit;border:0;color:var(--muted)}
a.ext.open:hover{color:var(--gold)}
.cp-btn{margin-left:5px;background:var(--panel2);color:var(--muted);border:1px solid var(--line);
border-radius:4px;font-size:11px;line-height:1;padding:2px 5px;cursor:pointer}
.cp-btn:hover{color:var(--gold);border-color:var(--gold)}
.pill{display:inline-block;padding:2px 9px;border-radius:11px;font-size:12px;
border:1px solid var(--line);margin-right:6px}
.ok{color:var(--green);border-color:rgba(117,199,122,.4)}
.warn{color:var(--gold);border-color:rgba(213,169,79,.4)}
.bad{color:var(--red);border-color:rgba(224,107,95,.4)}
.note{color:var(--muted);font-size:12.5px}
.box{border:1px solid var(--line);border-radius:8px;padding:13px 15px;
background:var(--panel);margin:12px 0}
.box.alert{border-color:var(--red);background:#1e1414}
.issue-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(178px,1fr));gap:11px}
.issue-card{background:var(--panel2);border:1px solid var(--line);border-radius:8px;
padding:9px;text-align:center}
.issue-card img{width:100%;max-width:150px;background:#fff;padding:5px;border-radius:6px;
image-rendering:pixelated}
.issue-name{font-size:12.5px;font-weight:600;margin-top:5px}
.issue-link{font-family:"JetBrains Mono",Consolas,monospace;font-size:8.5px;
color:var(--muted);word-break:break-all;margin-top:4px;cursor:pointer;
border:1px solid transparent;border-radius:4px;padding:2px}
.issue-link:hover{border-color:var(--gold);color:var(--gold)}
pre.cmd{background:#0b0d12;border:1px solid var(--line);border-left:3px solid var(--gold);
border-radius:6px;padding:10px 12px;overflow-x:auto;font-size:12.5px;line-height:1.55;
color:#cfe3ff;font-family:"JetBrains Mono",Consolas,monospace;margin:8px 0;
cursor:pointer;transition:border-color .12s}
pre.cmd:hover{border-color:var(--gold)}
ul.note{margin:6px 0 6px 18px;padding:0}
ul.note li{margin:3px 0}
#toast{position:fixed;left:50%;bottom:26px;transform:translateX(-50%) translateY(12px);
background:var(--panel2);color:var(--green);border:1px solid rgba(117,199,122,.45);
border-radius:8px;padding:8px 16px;font-size:13px;opacity:0;pointer-events:none;
transition:opacity .16s,transform .16s;z-index:99}
#toast.on{opacity:1;transform:translateX(-50%) translateY(0)}
@media(max-width:900px){nav.toc{display:none}main{padding:16px}}
@media print{nav.toc,.cp-btn,#toast{display:none}body{background:#fff;color:#000}}
"""

# file:// 下 navigator.clipboard 未必可用(不同浏览器对本地文件的安全上下文判定不一),
# 所以复制走"先 API、失败退回 execCommand"两条路。只写一条,在某些浏览器上
# 会静默失败 —— 单击没反应、也没有报错,是最难被人报上来的那种坏。
JS = """
(function(){
 var t=document.getElementById('toast'),h=null;
 function toast(m,ok){t.textContent=m;t.style.color=ok?'var(--green)':'var(--red)';
   t.style.borderColor=ok?'rgba(117,199,122,.45)':'rgba(224,107,95,.45)';
   t.classList.add('on');clearTimeout(h);h=setTimeout(function(){t.classList.remove('on')},1400)}
 function fallback(s){try{var a=document.createElement('textarea');a.value=s;
   a.setAttribute('readonly','');a.style.position='fixed';a.style.top='-1000px';
   document.body.appendChild(a);a.select();var r=document.execCommand('copy');
   document.body.removeChild(a);return r}catch(e){return false}}
 function copy(s){
   if(navigator.clipboard&&window.isSecureContext){
     navigator.clipboard.writeText(s).then(function(){toast('已复制',true)},
       function(){toast(fallback(s)?'已复制':'复制失败,请手动选中',fallback(s))})
   }else{toast(fallback(s)?'已复制':'复制失败,请手动选中',fallback(s))}}
 document.addEventListener('click',function(e){
   var el=e.target.closest('[data-copy]');
   if(!el)return; e.preventDefault(); copy(el.getAttribute('data-copy'))});
 // 目录高亮:看的是"当前视口里最靠上的那个标题",不是滚动像素数 ——
 // 各节高度差很大,按像素比例算会在长节里一直停在上一项。
 var links={},targets=[];
 document.querySelectorAll('nav.toc a[href^="#"]').forEach(function(a){
   var id=a.getAttribute('href').slice(1),el=document.getElementById(id);
   if(el){links[id]=a;targets.push(el)}});
 var seen={};
 var io=new IntersectionObserver(function(es){
   es.forEach(function(x){seen[x.target.id]=x.isIntersecting});
   var cur=null;
   for(var i=0;i<targets.length;i++){if(seen[targets[i].id]){cur=targets[i].id;break}}
   if(cur){for(var k in links)links[k].classList.toggle('active',k===cur)}
 },{rootMargin:'-8% 0px -70% 0px'});
 targets.forEach(function(el){io.observe(el)});
})();
"""



# ---- 运行手册 ------------------------------------------------------------
# 排查与日常运维的内容来自仓库里的 docs/RUNBOOK.md,在这里渲染成 HTML。
# 不在生成器里另写一份 —— 同一件事写两处,迟早有一处是错的;今天已经在
# panai_node_quota 的 shlex、panai_expiry 的停用/限速上各栽过一次。
_MD_INLINE = [
    (re.compile(r"`([^`]+)`"), lambda m: addr(m.group(1))),
    (re.compile(r"\*\*([^*]+)\*\*"), lambda m: "<strong>" + m.group(1) + "</strong>"),
]


def _inline(s):
    s = esc(s)
    for rx, fn in _MD_INLINE:
        s = rx.sub(fn, s)
    return s


def runbook_html(md_path):
    """把运行手册的 markdown 子集渲染成 HTML。

    只支持它实际用到的构件:## 标题、```代码块、- 列表、| 表格、--- 分隔、段落。
    刻意不引 markdown 库:多一个依赖,就多一处升级时会炸的地方,
    而这里要渲染的构件一只手数得过来。
    """
    if not md_path.exists():
        return '<p class="note">未找到 docs/RUNBOOK.md</p>', []
    lines = md_path.read_text(encoding="utf-8").splitlines()
    out, toc, i = [], [], 0
    in_code, code, in_tbl, tbl = False, [], False, []
    in_comment = False        # RUNBOOK.md 开头是 SPDX 的 HTML 注释块,
                              # 不跳过的话会被当成正文渲染成几行 "<!--"

    def flush_tbl():
        if not tbl:
            return
        head, *rest = tbl
        body = [r for r in rest if not set(r.replace("|", "").strip()) <= set("-: ")]
        cells = lambda r: [c.strip() for c in r.strip().strip("|").split("|")]
        out.append("<table><thead><tr>"
                   + "".join(f"<th>{_inline(c)}</th>" for c in cells(head))
                   + "</tr></thead><tbody>"
                   + "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells(r))
                             + "</tr>" for r in body)
                   + "</tbody></table>")
        tbl.clear()

    while i < len(lines):
        ln = lines[i]
        if in_comment or ln.lstrip().startswith("<!--"):
            in_comment = "-->" not in ln
            i += 1
            continue
        if ln.startswith("```"):
            if in_code:
                # 整块可复制:排查时要的是把命令拿走,不是逐行选中。
                body = "\n".join(code)
                out.append('<pre class="cmd cp" data-copy="' + esc(body)
                           + '" title="单击复制整段">' + esc(body) + "</pre>")
                code.clear()
            in_code = not in_code
            i += 1
            continue
        if in_code:
            code.append(ln)
            i += 1
            continue
        if ln.startswith("| "):
            in_tbl = True
            tbl.append(ln)
            i += 1
            continue
        if in_tbl:
            flush_tbl()
            in_tbl = False
        if ln.startswith("## "):
            title = ln[3:].strip()
            aid = "rb-" + hashlib.md5(title.encode()).hexdigest()[:6]
            toc.append((aid, title))
            out.append(f'<h3 id="{aid}">{_inline(title)}</h3>')
        elif ln.startswith("# "):
            pass                                  # 顶级标题由本节自己的 h2 承担
        elif ln.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                items.append(f"<li>{_inline(lines[i][2:])}</li>")
                i += 1
            out.append("<ul class=\"note\">" + "".join(items) + "</ul>")
            continue
        elif ln.strip() == "---":
            pass
        elif ln.strip():
            out.append(f'<p class="note">{_inline(ln.strip())}</p>')
        i += 1
    flush_tbl()
    return "".join(out), toc



# ---- 就地更新 ------------------------------------------------------------
# 默认**在原文档上改**,不是每次重建整篇。
#
# 为什么:整篇重写意味着任何人在文档里手工补的一句话、调的一处措辞,
# 都会被下一次生成静默抹掉 —— 而这份文档是要给人看、也会被人改的。
# 一个"你改了也白改"的产物,人就不会再改它,也就不会再维护它。
#
# 只重写**取自生产的活数据**那几节;叙述性章节一旦存在就原样保留。
# 想要整篇重来(改版式、加新章节)用 --rebuild。
LIVE_SECTIONS = {
    "s-conclusion",   # 账号数、节点数、每节点额度 —— 全部现取
    "s-nodes",        # 版本、地址、配额
    "s-policy",       # 编制与各组策略
    "s-subs",         # 229 个订阅与二维码
    "s-cert",         # 证书到期与轮转
    "s-runbook",      # 渲染自 docs/RUNBOOK.md
    # 处置分级不是叙述,是策略的直接投影:速率、阈值、封号条件、豁免名单
    # 全部来自 config.json 与 alert-settings.json 的合并结果。
    # 2026-09-07 把它从"原样保留"移进来 —— 此前它被当叙述保留,
    # 于是策略改成两档限速之后,表里还写着 100KB/s 与"仅电信网络",
    # 而生成器里那段新代码根本没机会跑。一份说着旧规矩的处置表,
    # 比没有表更危险:它会让人按已经不存在的规则去判断要不要叫醒谁。
    "s-enforce",      # 违规处置分级
    # 客户端表同样不是叙述,是策略的直接投影:哪个客户端是首选、要求什么
    # 内核版本下限。2026-09-17 把 iOS 首选从 v2rayTun 改成 Streisand,
    # 改了生成器、跑了生成器、看到"✓ 已生成" —— 而文档里那一行纹丝未动,
    # 因为这一节当时还在"原样保留"里。与 s-enforce 当年一模一样的坑。
    # 一份指着旧客户端的安装表,会让人照它去装一个已经不用的 App。
    "s-clients",      # 各平台客户端与下载入口
    # 运维基线同理:nginx 版本、SSH 是否关口令、logrotate —— 全是现状不是叙述。
    # 2026-09-17 它里面还写着"四台统一 nginx"和一处"订阅口 200"的笔误。
    "s-ops",          # 运维基线
}
_SEC = re.compile(r'<section id="([^"]+)">.*?</section>', re.S)
_NAV = re.compile(r'<nav class="toc">.*?</nav>', re.S)
_STYLE = re.compile(r"<style>.*?</style>", re.S)
_SUBLINE = re.compile(r'<div class="sub">.*?</div>', re.S)


def update_in_place(old_text, new_text):
    """把新文档里的活数据节搬进旧文档,其余原样保留。

    同时更新样式、目录与页头那行时间戳 —— 它们是骨架不是内容,
    留着旧的会让新章节没有样式、目录里没有入口。
    返回 (结果文本, 变更说明列表)。
    """
    fresh = {m.group(1): m.group(0) for m in _SEC.finditer(new_text)}
    seen, notes = set(), []

    def swap(m):
        sid = m.group(1)
        seen.add(sid)
        if sid in LIVE_SECTIONS and sid in fresh:
            if fresh[sid] != m.group(0):
                notes.append(f"更新 {sid}")
            return fresh[sid]
        return m.group(0)

    out = _SEC.sub(swap, old_text)

    # 新增的章节(旧文档里没有)追加到「数据来源与署名」之前 ——
    # 那一节按惯例收尾,新内容插在它前面。
    added = [s for s in fresh if s not in seen]
    if added:
        order = [m.group(1) for m in _SEC.finditer(new_text)]
        for sid in sorted(added, key=order.index):
            anchor = '<section id="s-source">'
            block = fresh[sid] + "\n\n"
            out = out.replace(anchor, block + anchor, 1) if anchor in out else out + block
            notes.append(f"新增 {sid}")

    # 叙述性章节里也会内嵌活值(例如客户端要求里的 xray 版本)。
    # 整节替换会连人改过的措辞一起冲掉,所以只刷新打了标记的那一处 ——
    # 与两份指南用的是同一套办法:散文归人,数字归生产。
    live_vals = {}
    for m in re.finditer(r'<span data-live="([a-z_]+)"[^>]*>(.*?)</span>', new_text, re.S):
        live_vals.setdefault(m.group(1), m.group(2))

    def refresh(m):
        key, cur = m.group(1), m.group(2)
        want = live_vals.get(key)
        if want is not None and want != cur:
            notes.append(f"刷新 {key}: {cur} → {want}")
            return m.group(0).replace(">" + cur + "<", ">" + want + "<", 1)
        return m.group(0)

    out = re.sub(r'<span data-live="([a-z_]+)"[^>]*>(.*?)</span>', refresh, out, flags=re.S)

    for rx, what in ((_STYLE, "样式"), (_NAV, "目录"), (_SUBLINE, "页头")):
        m = rx.search(new_text)
        if m and rx.search(out) and rx.search(out).group(0) != m.group(0):
            out = rx.sub(lambda _: m.group(0), out, count=1)
            notes.append(f"更新{what}")
    return out, notes


def sanitize(text, data, nodes):
    """脱敏:供入库的版本。

    仓库是私有的,但文档会被转手、被截图、被贴进工单 —— 229 个订阅地址
    等于 229 把钥匙,不该跟着代码一起走。

    做法是"先替换、再自证":替换完必须扫一遍确认真的没漏。一个可能漏掉
    一项而不出声的脱敏器,比不脱敏更危险 —— 因为它让人放心地分发。
    """
    subs = [u["sub"] for u in data["users"] if u.get("sub")]
    base = (data.get("sub_base") or "").rstrip("/")
    dom = re.sub(r"^https?://", "", base).split("/")[0] if base else ""
    for i, n in enumerate(nodes, 1):
        text = text.replace(str(n["address"]), f"NODE{i}_IP")
    text = text.replace(PANEL_IP, "PANEL_IP")
    if dom:
        text = text.replace(dom, "sub.example.com")

    leak = []
    for n in nodes:
        if str(n["address"]) in text:
            leak.append(str(n["address"]))
    if PANEL_IP in text:
        leak.append(PANEL_IP)
    if dom and dom in text:
        leak.append(dom)
    for s in subs:
        tail = s.rstrip("/").rsplit("/", 1)[-1]
        if tail and len(tail) > 8 and tail in text:
            leak.append("订阅ID " + tail[:6] + "…")
    if leak:
        sys.exit("✗ 脱敏未通过,以下仍出现在产物中:" + "、".join(sorted(set(leak))[:6]))
    return text


def xray_version_summary(nodes, fleet):
    """只在所有在册节点都返回版本时汇总，避免将单台结果当成全网版本。"""
    versions = [(fleet.get(n["code"]) or {}).get("xray") for n in nodes]
    if not versions or not all(versions):
        return "未核验"
    distinct = list(dict.fromkeys(versions))
    return distinct[0] if len(distinct) == 1 else f"版本不一致（{'、'.join(distinct)}）"


def build(data, fleet, no_fleet=False, safe=False):
    nodes = sorted(data["nodes"],
                   key=lambda n: NODE_ORDER.index(n["code"]) if n["code"] in NODE_ORDER else 99)
    # 2026-09-07 起配额有两层:单节点 10GB 只是**降速阈值**(超了只在那台降速,
    # 换节点仍满速);合计 300GB 才是**总额度**,用尽则四台一起降到最低档。
    # 总额度是常量,加减节点都不变 —— 写成"各节点上限之和"的话,每加一台机器
    # 所有人的额度就悄悄涨一截,而配置里没有一处写着这件事。
    # 节点数量必须现算。文档里原本到处写死"四台/四节点",2026-09-17 加到第五台
    # 之后每一处都变成谎话 —— 而这份文档是对外分发凭据的依据。
    nn = len(nodes)
    _CN = {1: "一", 2: "两", 3: "三", 4: "四", 5: "五", 6: "六", 7: "七", 8: "八"}
    ntai = f"{_CN.get(nn, nn)}台"
    njie = f"{_CN.get(nn, nn)}节点"
    q = data.get("quota") or {}
    node_gb = q.get("node_throttle_gb", 10)
    total_gb = q.get("total_gb", 300)
    # 按**实际节点**建,不按 NODE_ORDER —— 后者是显示顺序,写死且会漏掉新节点。
    # 2026-09-17 加第五台时这里就漏了它:配额是策略的一部分,漏一台等于文档
    # 对那台只字不提,而它照样在收流量。
    node_cap = {n["code"]: node_gb for n in nodes}
    cap_txt = (f"单节点 {node_gb:g}GB 降速阈值 · 全节点合计 {total_gb:g}GB 总额度")
    nw = data.get("netwatch") or {}
    chain = data.get("chain") or {}
    never = data.get("never_auto_disable") or []

    def group_of(n):
        return re.sub(r"-\d+$", "", n or "")

    users = sorted(data["users"],
                   key=lambda u: (GROUP_ORDER.index(group_of(u["name"]))
                                  if group_of(u["name"]) in GROUP_ORDER else 99, u["name"]))
    by_group = {}
    for u in users:
        by_group.setdefault(group_of(u["name"]), []).append(u)
    groups = [g for g in GROUP_ORDER if by_group.get(g)]
    total = len(users)

    def qr(text):
        img = qrcode.make(text, box_size=3, border=1)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

    def gid(g):
        # 锚点必须跨次稳定 —— 用 hash() 会随 PYTHONHASHSEED 每次进程变一次,
        # 上一版文档里分享出去的 #锚点 下次生成就失效了。
        return "g-" + hashlib.md5(g.encode("utf-8")).hexdigest()[:8]

    # ---- 目录 ----------------------------------------------------------
    SECTIONS = [("s-conclusion", "当前生产结论"), ("s-nodes", "节点"),
                ("s-policy", "编制与策略"), ("s-clients", "客户端"),
                ("s-enforce", "违规处置分级"), ("s-subs", "订阅地址与二维码"),
                ("s-panel", "管理面板"), ("s-ops", "运维基线"),
                ("s-cert", "证书与续期"), ("s-accept", "验收自检"),
                ("s-runbook", "排查与日常运维"),
                ("s-source", "数据来源与署名")]
    rb_html, rb_toc = runbook_html(
        Path(__file__).resolve().parent.parent / "docs" / "RUNBOOK.md")
    toc = ['<nav class="toc"><div class="t">目录</div>']
    for sid, title in SECTIONS:
        toc.append(f'<a href="#{sid}">{esc(title)}</a>')
        if sid == "s-runbook" and rb_toc:
            # 与分组一样默认收起,理由相同:目录先给全貌。
            toc.append("<details><summary>")
            toc.append(f'<span>按故障场景</span><span class="n">{len(rb_toc)} 节 '
                       f'<span class="caret">▾</span></span></summary>')
            for aid, title in rb_toc:
                toc.append(f'<a class="sub2" href="#{aid}">{esc(title)}</a>')
            toc.append("</details>")
        if sid == "s-subs" and not safe:
            # 默认收起:19 个分组把上面 11 个章节挤出视野,
            # 目录的用处是一眼看到全貌,不是先滚动两屏。
            toc.append("<details><summary>")
            toc.append(f'<span>按分组</span><span class="n">{len(groups)} 组 '
                       f'<span class="caret">▾</span></span></summary>')
            for g in groups:
                toc.append(f'<a class="sub2" href="#{gid(g)}">{esc(g)} '
                           f'<span class="note">{len(by_group[g])}</span></a>')
            toc.append("</details>")
    toc.append("</nav>")

    # ---- 节点表(版本现取) ----------------------------------------------
    def node_rows():
        out = []
        for n in nodes:
            f = fleet.get(n["code"]) or {}
            if no_fleet:
                ver = '<span class="note">未核</span>'
            elif f.get("xray"):
                svc_ok = f.get("xray_svc") == "active" and f.get("nginx_svc") == "active"
                cls = "ok" if svc_ok else "bad"
                ver = (f'<span class="{cls}">xray {esc(f["xray"])}</span><br>'
                       f'<span class="note">nginx {esc(f.get("nginx") or "?")}</span>')
            else:
                ver = '<span class="bad">取不到</span>'
            cap = f"职能号每账号 {node_gb:g} GB 后降速"
            out.append(f"<tr><td>{addr(n['code'])}</td><td>{esc(n['label'])}</td>"
                       f"<td>{addr(str(n['address']) + ':' + str(n['port']))}</td>"
                       f"<td>{cap}</td><td>{ver}</td><td>{esc(n.get('provider') or '—')}</td></tr>")
        return "".join(out)

    def group_rows():
        out = []
        for g in groups:
            if g in NO_RECORD:
                policy = ('<span class="ok">独任岗 · 全球 · 不限量 · 不限并发 · '
                          '<strong>不记录不统计</strong></span>')
            elif g in UNLIMITED:
                policy = (f'<span class="ok">全球 · 不限量 · 不限并发 · {njie}</span>'
                          ' · 统计流量 · 非深圳电信仅提示')
            else:
                policy = (f"{njie};单节点 {node_gb:g}GB 后<strong>该节点</strong>"
                          f"降速 1MB/s;合计 {total_gb:g}GB 用尽则{ntai}降速 10KB/s;"
                          f"并发 5(超出<span class=\"bad\">封号</span>);"
                          f"非深圳电信仅提示;"
                          f'二次代理<span class="bad">封号</span>')
            out.append(f"<tr><td><strong>{esc(g)}</strong></td>"
                       f"<td>{len(by_group[g])}</td><td>{policy}</td></tr>")
        return "".join(out)

    def cards():
        if safe:
            # 脱敏版不放二维码与订阅地址 —— 它们就是凭据本身,
            # 留一个占位说明比留一堆打了码的图更诚实。
            return ('<div class="box"><p class="note" style="margin:0">'
                    f"入库版本不含订阅地址与二维码。生产版按分组陈列 {total} 个账号的"
                    "订阅二维码与地址,由 <code>scripts/gen-ops-doc.py</code> 生成,"
                    "权限 600,不入版本库。</p></div>")
        out = []
        for g in groups:
            out.append(f'<h3 id="{gid(g)}">{esc(g)} · {len(by_group[g])} 个</h3>'
                       f'<div class="issue-grid">')
            for u in by_group[g]:
                if not u["sub"]:
                    continue
                out.append(
                    f'<div class="issue-card">'
                    f'<img alt="{esc(u["name"])}" src="{qr(u["sub"])}">'
                    f'<div class="issue-name">{esc(u["name"])}</div>'
                    f'<div class="issue-link cp" data-copy="{esc(u["sub"])}" '
                    f'title="单击复制订阅地址">{esc(u["sub"])}</div></div>')
            out.append("</div>")
        return "".join(out)

    UNKNOWN = '<span class="note">未核</span>'

    def cert_rows():
        out = []
        for n in nodes:
            f = fleet.get(n["code"]) or {}
            cell = esc(f.get("cert")) if f.get("cert") else UNKNOWN
            rot = "轮转已配" if (f.get("rotate") or 0) else "—"
            out.append(f"<tr><td>{addr(n['code'])}</td><td>{cell}</td><td>{rot}</td></tr>")
        return "".join(out)

    def ports_note():
        """管理机上各节点的专用入口。从本机 xray-client 配置现读,不写死。

        这里原本是一串手写的"A1 10828/10829 · …" —— 2026-09-17
        它同时漏了新加的 IAD、又留着已退订的 A2,而端口本来就只存在于本机配置里。
        读不到就直说,不要留一串可能对不上的数字。
        """
        try:
            # 模块在 src/,而本脚本在 scripts/ —— 不补路径会 ImportError,
            # 而 except 会把它和"配置读不到"混成同一句话,查不出真因。
            _src = str(Path(__file__).resolve().parents[1] / "src")
            if _src not in sys.path:
                sys.path.insert(0, _src)
            import panai_nodes as _pn
        except Exception as exc:
            return f"节点推导模块加载失败({type(exc).__name__}),端口未列;"
        try:
            got = _pn.nodes_from_client_config()
        except Exception:
            return "本机 xray-client 配置读不到,端口未列;"
        # 只列**在册节点**。管理机上可能留着已退订节点的出站(2026-09-17 摘掉
        # USA-LAX-A2 时就是如此),那是本机的事,不该漏进对外文档。
        live = {n["code"] for n in nodes}
        got = {c: v for c, v in got.items() if c in live}
        if not got:
            return "本机 xray-client 未配置任何在册节点的专用口;"
        order = {c: i for i, c in enumerate(NODE_ORDER)}
        items = sorted(got.items(), key=lambda kv: order.get(kv[0], 99))
        return " · ".join(f"{c} {addr(str(v['socks']))}/{addr(str(v['http']))}"
                          for c, v in items) + ";"

    fleet_note = ("" if not no_fleet else
                  '<p class="note">本次以 <code>--no-fleet</code> 生成,'
                  "版本、证书、轮转三栏未向节点现取,标为「未核」。</p>")

    panel_url = f"https://{PANEL_IP}:{PANEL_PORT}/"
    kern = "26.3.27"

    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PanAI-FreeVPN · 运维管理文档</title><style>{CSS}</style></head><body>
<header><h1>PanAI-FreeVPN · 运维管理文档</h1>
<div class="sub">{njie} · ML-KEM-768 后量子加密 · {total} 个账号 · 生成时间 {STAMP}
· 由 <code>scripts/gen-ops-doc.py</code> 从生产数据生成,请勿手工编辑</div></header>
<div class="wrap">{"".join(toc)}<main>

<section id="s-conclusion"><h2>当前生产结论</h2>
<p>{"".join(f'<span class="pill ok">{esc(n["code"])}</span>' for n in nodes)}</p>
<p>四个出口 <strong>全部对所有账号开放</strong>(准入与订阅发布均为 all)。
{len(UNLIMITED)} 个不限制组与独任岗全球不限量、不限并发;
{len(groups) - len([g for g in groups if g in UNLIMITED])} 个职能组按两层配额:{cap_txt}。
单节点超阈值只在<strong>那一台</strong>降到 1MB/s,换节点仍是全速;
合计用尽总额度才{ntai}一起降到 10KB/s。<strong>降速不断线。</strong></p>
<p><strong>所有账号允许全球网络登录</strong>(2026-09-07 起)。
非深圳电信网络<strong>只飞书提示,不做任何处置</strong> ——
登录地点不再是限速或断线的理由。会封号的只有两件事:
<span class="bad">二次代理</span>与<span class="bad">并发 IP 超过 5</span>,
且都只对职能号生效,通知正文自带解封步骤。</p>
<p><strong>{esc("、".join(sorted(NO_RECORD)))}</strong> 两个独任岗
<strong>不记录、不统计</strong>任何流量与登录地点;其余各组一律统计。</p>
<p class="note">文中所有<strong>地址单击即复制</strong>,外部链接单击跳转、旁边的 ⧉ 复制地址。</p>
</section>

<section id="s-nodes"><h2>节点</h2>
<table><thead><tr><th>节点码</th><th>位置</th><th>地址</th><th>配额</th>
<th>版本(现取)</th><th>供应商</th></tr></thead>
<tbody>{node_rows()}</tbody></table>{fleet_note}
<p class="note">专用入口(管理机调试用):{ports_note()}
自动入口 SOCKS {addr("10808")} / HTTP {addr("10809")}。</p>
</section>

<section id="s-policy"><h2>编制与策略</h2>
<table><thead><tr><th>分组</th><th>编制</th><th>策略</th></tr></thead>
<tbody>{group_rows()}</tbody></table>
{f'''<div class="box"><p style="margin:0 0 6px"><strong>职能组的入网限制</strong></p>
<p class="note" style="margin:0">{len(nw.get("patterns") or [])} 个职能组
<strong>只允许从广东省的中国电信网络登录</strong>。
出广东省(异地登录)、境外、以及非三大运营商的机房/云主机地址(外网登录),
与使用联通/移动同级,均判为违规;同一账号同一 IP 连续
{nw.get("strikes", 3)} 次触发处置。所有违规实时通知负责人。
<br>归属地由本机离线库判定(中国大陆用 ip2region,ASN 用 IPtoASN 的 BGP 数据,
境外用 DB-IP),<strong>不再把任何 IP 发往外部接口</strong>。</p></div>'''
 if nw.get("patterns") else ""}
</section>

<section id="s-clients"><h2>客户端</h2>
<div class="box alert"><p style="margin:0 0 6px"><strong style="color:var(--red)">
🔒 客户端内核版本要求</strong></p>
<p class="note" style="margin:0">{ntai}节点的 Xray-core 版本为
<strong><span data-live="xray_version">{esc(xray_version_summary(nodes, {} if no_fleet else fleet))}</span></strong>。节点启用
<strong>VLESS Encryption(ML-KEM-768 后量子密钥封装)+ REALITY</strong>。
服务端启动时给出的硬性下限是:客户端 Xray 核心 <strong>≥ {kern}</strong>,
低于此版本可能被拒绝握手。
<br><br>
<strong>连不上时怎么判断是不是版本问题:</strong>版本不符通常表现为
<em>握手阶段立刻失败</em>(连接被重置 / TLS 握手错误 / 日志出现 REALITY 相关拒绝),
而不是所有报错都是这个原因。订阅拉不到(客户端提示更新订阅失败)是
<em>取订阅</em>的问题,与内核版本无关 —— 多半是用浏览器或微信打开了链接(见下)。
请先看客户端日志再判断,不要一律归因为版本。</p></div>

<div class="box"><p style="margin:0 0 6px"><strong>各平台客户端</strong></p>
<p class="note" style="margin:0 0 10px"><strong style="color:var(--gold)">
全平台首选 v2rayN / v2rayNG</strong> —— 它们与 Xray-core 同属 2dust,内核跟进最快,
本服务用到的 VLESS Encryption 需要较新的核心,跟不跟得上直接决定能不能连。
<br>v2rayTun 作为备选:使用中可能出现报错(如扫码时提示 error),
多为其内置 Xray 核心版本偏旧所致。服务端侧已逐项排查过 ——
证书、base64 填充、响应头、链接编码、{njie}一致性均无异常,
所以遇到这类提示<strong>先换 v2rayN / v2rayNG 复验</strong>,不必怀疑订阅本身。</p>
<table><thead><tr><th>平台</th><th>客户端</th><th>下载</th><th>说明</th></tr></thead><tbody>
<tr><td>Windows / Linux / macOS</td><td>v2rayN</td>
<td>{link("https://github.com/2dust/v2rayN/releases")}</td>
<td><strong>首选</strong>。订阅设置里粘贴链接,
<strong>「备注」一栏请手动填 {addr("Arch-GPT")}</strong> ——
v2rayN 的订阅处理只解析内容、<strong>不读响应头</strong>
(已核对其 <code>SubscriptionHandler</code> 源码),
所以服务端发的分组名它收不到;留空会显示成 <code>import_sub</code>。
其它客户端(Streisand / v2rayTun / v2rayNG)会自动取到,无需手填</td></tr>
<tr><td>Android</td><td>v2rayNG</td>
<td>{link("https://github.com/2dust/v2rayNG/releases")}</td>
<td><strong>首选</strong>。选 arm64-v8a 那个 apk</td></tr>
<tr><td>Windows / macOS / Android</td><td>v2rayTun</td>
<td>{link("https://v2raytun.com/")}</td>
<td>备选。官网按平台跳转,扫码导入</td></tr>
<tr><td>iOS / iPadOS</td><td>Streisand</td>
<td>{link("https://apps.apple.com/us/app/streisand/id6450534064")}<br>
官网 {link("https://streisandapp.com/")}</td>
<td><strong>首选</strong>(2026-09-17 起取代 v2rayTun)。Xray 内核,
支持 VLESS(Reality)。<strong>需非中国区 Apple ID</strong>
(中国区 App Store 已下架此类应用)。
<strong>首次部署必须先在一台设备上验通</strong> —— 见下方说明,
内置 Xray 核心低于 {kern} 时握不上后量子加密,
症状是"连不上、也查不出原因"</td></tr>
<tr><td>华为鸿蒙</td><td>v2rayNG</td>
<td>{link("https://github.com/2dust/v2rayNG/releases")}</td>
<td>建议<strong>依次尝试</strong>安装 {addr("arm64-v8a.apk")} →
{addr("universal.apk")} → {addr("armeabi-v7a.apk")},装上哪个用哪个</td></tr>
</tbody></table>
<p class="note" style="margin:6px 0 0"><strong>换客户端前务必先验一台:</strong>
客户端能不能用,取决于它内置的 Xray 核心版本(需 ≥ {kern}),
而应用商店的版本号不等于内核版本号,官网也未必写。
拿一个测试账号在目标设备上实连一次,是唯一可靠的判断方式。</p></div>

<div class="box"><p style="margin:0 0 6px"><strong>订阅只对 Xray 系客户端下发</strong></p>
<p class="note" style="margin:0">浏览器、微信内置浏览器、curl 等取订阅一律返回 404 ——
链接即使被转发也拿不到内容。因此<strong>必须在客户端里导入</strong>(v2rayN 订阅设置粘链接 /
v2rayTun 扫码),不要用微信扫一扫或粘进浏览器验证。每个编号只给一人,请勿共用。</p></div>
</section>

<section id="s-enforce"><h2>违规处置分级</h2>
<table><thead><tr><th>行为</th><th>账号类型</th><th>处置</th><th>通报</th></tr></thead><tbody>
<tr><td>二次代理(把本服务再转发出去)</td><td>职能号</td>
<td><span class="bad">立即封号</span>,{ntai}准入一并移除</td>
<td>私发 + AIGC部门组群 + 主群,<strong>正文带解封步骤</strong></td></tr>
<tr><td>并发 IP 超过 5</td><td>职能号</td>
<td><span class="bad">封号</span>(不再封 IP;只计 300 秒内活跃的 IP)</td>
<td>同上</td></tr>
<tr><td>二次代理</td><td>不限制组 / 独任岗</td>
<td><span class="warn">仅告警</span>,中央守卫拒绝自动停用</td><td>飞书私发负责人</td></tr>
<tr><td>单节点用量 ≥ {node_gb:g}GB</td><td>职能号</td>
<td><span class="warn">仅该节点降速 1MB/s</span>,其余节点不受影响</td>
<td>面板可见</td></tr>
<tr><td>全节点合计 ≥ {total_gb:g}GB</td><td>职能号</td>
<td><span class="warn">{ntai}一起降速 10KB/s</span></td><td>面板可见</td></tr>
<tr><td>账号到期</td><td>全部</td>
<td><span class="warn">降速(不停用)</span></td><td>面板可见</td></tr>
<tr><td>非深圳电信网络登录</td><td><strong>全部</strong></td>
<td><span class="ok">只提示,不处置</span> —— 所有账号允许全球网络登录</td>
<td>飞书私发负责人</td></tr>
</tbody></table>
<div class="box alert"><p class="note" style="margin:0">
<strong style="color:var(--red)">无限量号永远不会被自动封号。</strong>
这一条由面板接口中央拦截,不依赖任何一处调用方自觉:
凡 <code>auto=true</code> 且要停用的请求,只要账号属于
{esc("、".join(never) or "无限量组")} 中任一组,一律拒绝并回报原因。
需要停用只能在面板上手工操作。</p></div>
<p class="note">现行生效值取自 <code>config.json</code> 与
<code>alert-settings.json</code> 的<strong>合并结果</strong>,不是配置原始值 ——
面板上调过的处置以合并后为准。二次代理处置
= <code>{esc(chain.get("action") or "disable")}</code>;
登录地点处置 = <code>{esc(nw.get("action") or "alert")}</code>
(<code>alert</code> = 只提示,这是现行口径)。</p>
<div class="box"><p class="note" style="margin:0">
<strong>豁免账号</strong>(2026-09-07 起):
{esc("、".join(data.get("exempt") or []) or "无")} ——
这几个账号不做任何登录地点 / IP 违规检测与统计,
名单在 <code>alert-settings.json</code> 的 <code>exempt_accounts</code>。
免流量记账的分组是 {esc("、".join(data.get("no_record") or []) or "无")},
两者是两件事:前者免检测,后者免记账。</p></div>
</section>

<section id="s-subs"><h2>订阅地址与二维码</h2>
<p class="note">每个账号有两种取用地址:<code>&lt;订阅&gt;</code> 为通用 vless 链接列表(下方二维码);
<code>&lt;订阅&gt;.json</code> 为完整 Xray 配置,内含 observatory 自动选路,节点失效时客户端内核
自动切换。需要自动选路的账号可在管理面板「订阅治理」页单独出码。
<strong>单击任一订阅地址即复制。</strong></p>
{cards()}
</section>

<section id="s-panel"><h2>管理面板</h2>
<table><tbody>
<tr><th>动态控制台</th><td>{linkaddr(panel_url)}
<br><span class="note">设备与连接 / 用户管理 / 订阅治理 / 安全审计 / 每节点配额 / 节点</span></td></tr>
<tr><th>静态快照</th><td>{linkaddr(panel_url + "ops.html")}
<span class="note">(每小时生成)</span></td></tr>
<tr><th>登录</th><td>HTTP Basic 账号 {addr("ops")},进入后再用管理员密钥登录面板</td></tr>
</tbody></table>
<p class="note">面板可一键下线/停用/恢复账号、封禁解封 IP、换发订阅(旧地址在全部副本同步撤销
并逐台核实)、查看订阅拉取审计与首用绑定违规、批量登记归属人与设备。</p></section>

<section id="s-ops"><h2>运维基线</h2>
<table><thead><tr><th>项</th><th>现状</th></tr></thead><tbody>
<tr><td>nginx</td><td>{ntai}统一 nginx.org 稳定版({link("https://nginx.org/")}),
订阅口 2096</td></tr>
<tr><td>Xray 更新</td><td>每周自动检查上游版本,
{link("https://github.com/XTLS/Xray-core", "github.com/XTLS/Xray-core")};
升级按节点滚动,不同时停机</td></tr>
<tr><td>访问日志</td><td>已配 logrotate(<code>copytruncate</code>,xray 不重启即续写);
行为报表同时读当前日志与轮转出去的历史</td></tr>
<tr><td>服务自愈</td><td>nginx / xray 均 <code>Restart=on-failure</code>,
演练中 SIGKILL 后 2 秒恢复</td></tr>
<tr><td>SSH</td><td>{ntai}均已关闭口令登录,仅密钥</td></tr>
<tr><td>冷备</td><td>面板机每日打包到备份机;
自检 O 层会<strong>真的解包</strong>核对名册与模块可编译,而不只是核对传输完整</td></tr>
</tbody></table></section>

<section id="s-cert"><h2>证书与续期</h2>
<p class="note">订阅域名轮询解析到全部节点,{ntai}<strong>同一张证书</strong>,
但只有一台持有 <code>/etc/letsencrypt</code>。Let's Encrypt 验证时会从轮询解析里
<strong>随机挑一个 IP</strong>,所以{ntai}的 :80 都必须能应答 —— 非证书机把
<code>/.well-known/acme-challenge/</code> <strong>反代</strong>到证书机(只有一处持有挑战文件,
同步方案存在赶不上的时序窗口),其余路径一律 404。
续期后由 deploy 钩子推送到可直连的节点,登录不过去的节点自己每日拉取。</p>
<table><thead><tr><th>节点</th><th>证书到期(现取)</th><th>日志轮转</th></tr></thead>
<tbody>{cert_rows()}</tbody></table>
<p class="note">详见仓库 <code>server/cert/README.md</code>。</p></section>

<section id="s-accept"><h2>验收自检</h2>
<p class="note">一条命令跑完全量验收:<code>python3 scripts/selftest.py</code>
(生产时段加 <code>--quick</code> 跳过耗时项,<code>--only L,M</code> 只跑指定层)。
共 15 层:编制与额度、订阅、节点健康、服务端准入、本机出口、内核选路、归属地库、
入网判据、面板接口、守护与定时器、处置设施、证书与续期、性能预算、运维基线、备份可恢复性。</p>
<p class="note">判据一旦被自检固化,就不再依赖任何人记得去查 ——
本轮多处回归正是自检抓到的,而不是复查发现的。</p></section>

<section id="s-runbook"><h2>排查与日常运维</h2>
<p class="note">按<strong>"会真的把人叫起来的故障"</strong>组织,不是按模块。
每段命令<strong>单击整块即复制</strong>。内容与仓库 <code>docs/RUNBOOK.md</code>
同源 —— 改那一份、重跑生成器,不要在本文档里手改。</p>
{rb_html}
</section>

<section id="s-source"><h2>数据来源与署名</h2>
<p class="note">IP 归属地判定全部使用<strong>本机离线库</strong>,任何 IP 都不再发往外部接口:</p>
<table><thead><tr><th>用途</th><th>数据源</th><th>许可</th><th>更新</th></tr></thead><tbody>
<tr><td>中国大陆省 / 市</td>
<td>ip2region · {link("https://github.com/lionsoul2014/ip2region", "github.com/lionsoul2014/ip2region")}</td>
<td>Apache-2.0 OR MIT</td><td>随上游</td></tr>
<tr><td>ASN / 机构(认机房与云主机)</td>
<td>IPtoASN · {link("https://iptoasn.com/", "iptoasn.com")}</td>
<td>PDDL 1.0 公共域</td><td>每日 04:40</td></tr>
<tr><td>境外国家 / 城市</td>
<td>IP Geolocation by DB-IP · {link("https://db-ip.com/", "db-ip.com")}</td>
<td>CC-BY 4.0</td><td>每月 5 日</td></tr>
</tbody></table>
<p class="note">按 CC-BY 4.0 署名要求:<strong>IP Geolocation by DB-IP</strong>
({link("https://db-ip.com/", "db-ip.com")})。更新前会用一组已知归属的锚点 IP 校验新库,
校验不通过则保持现役文件不动并告警 —— 一份下坏的上游数据直接上线,
后果是判据集体失准。</p></section>
</main></div>
<div id="toast"></div><script>{JS}</script></body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path.home() / "下载/PanAI-FreeVPN-运维管理文档.html"))
    ap.add_argument("--no-fleet", action="store_true", help="跳过逐节点现取")
    ap.add_argument("--rebuild", action="store_true",
                    help="整篇重建(改版式/加章节时用);默认是在原文档上就地更新")
    ap.add_argument("--keep-backup", action="store_true",
                    help="生成前把旧文档另存一份(默认不留:备份等于多一份凭据副本)")
    ap.add_argument("--safe", action="store_true",
                    help="同时生成脱敏版到 docs/(供入库,不含订阅地址与二维码)")
    a = ap.parse_args()
    out = Path(a.out)

    print("  从面板机读取编制与策略…")
    data = fetch_panel()
    fleet = {}
    if not a.no_fleet:
        print("  逐节点现取版本 / 证书 / 轮转…")
        fleet = fetch_fleet(data["nodes"])
        miss = [c for c, v in fleet.items() if not v.get("xray")]
        if miss:
            print(f"  ! 取不到:{'、'.join(miss)}(该栏将标为「取不到」,不影响其余内容)")
    print(f"  账号 {len(data['users'])} 个 · 节点 {len(data['nodes'])} 个 · 生成二维码中…")
    html_out = build(data, fleet, a.no_fleet)

    # 默认不留备份。这份文档是**可重新生成**的,而每一份备份都是 229 条订阅凭据
    # 的完整副本 —— 攒了十几份就是十几份凭据散在下载目录里,其中还包括已经换发
    # 作废的旧地址。要回滚就重跑一次生成器,不需要靠留底。
    if a.keep_backup and out.exists():
        bak = out.with_name(out.stem + f".bak-{time.strftime('%Y%m%d-%H%M%S')}.html")
        shutil.copy2(out, bak)
        os.chmod(bak, 0o600)
        print(f"  原文档已备份:{bak.name}")
    if out.exists() and not a.rebuild:
        old_text = out.read_text(encoding="utf-8")
        html_out, notes = update_in_place(old_text, html_out)
        if not notes:
            print("  文档已是最新,未改动")
        else:
            print("  就地更新:" + "、".join(notes))
        # 手工改动落在非活数据节里的,原样保留 —— 报个数让人放心。
        kept = len([s for s in re.findall(r'<section id="([^"]+)">', old_text)
                    if s not in LIVE_SECTIONS])
        print(f"  原样保留 {kept} 个叙述性章节(在里面手改的内容不会被覆盖)")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(html_out)
    # os.open 的 mode 只在**创建**文件时生效。文件已存在时沿用原权限 ——
    # 上一版就此报了一句没验证过的"权限 600",而实际是 644/664。
    # 显式 chmod,并且回报真实读到的权限,不回报我以为的那个。
    os.chmod(out, 0o600)
    mode = oct(out.stat().st_mode & 0o777)[2:]
    print(f"  ✓ 已生成 {out}({len(html_out) // 1024} KB,权限 {mode})")
    if mode != "600":
        print("  ! 权限不是 600,请人工检查 —— 这份文件里有 229 条订阅凭据")

    if a.safe:
        nodes = sorted(data["nodes"],
                       key=lambda n: (NODE_ORDER.index(n["code"])
                                      if n["code"] in NODE_ORDER else 99))
        safe_html = sanitize(build(data, fleet, a.no_fleet, safe=True), data, nodes)
        sp = Path(__file__).resolve().parent.parent / "docs" / "PanAI-FreeVPN-运维管理文档.safe.html"
        sp.write_text(safe_html, encoding="utf-8")
        os.chmod(sp, 0o644)   # 不含凭据,入库版可读
        print(f"  ✓ 已生成脱敏版 {sp.name}({len(safe_html) // 1024} KB,已自证无泄漏)")


if __name__ == "__main__":
    main()

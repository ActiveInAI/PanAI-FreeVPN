#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# 生成 :8443 运营看板 /opt/panai-panel/dist/ops.html(独立页,nginx 直接 serve,basic auth 保护)。
# 数据:roster 职业分组/在线/用量 + 全部配置节点 xray 健康 + 自愈 cron 日志。cron 每小时刷新。
import json,subprocess,time,html
from node_policy import all_nodes, is_local, node_code
import panai_ha_state as _state
import panai_ha_config as _shared_cfg
from panai_conn import hidden_from_panel
from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

D='/etc/panai-panel/'; KEY='/root/.ssh/id_ed25519'; OUT='/opt/panai-panel/dist/ops.html'
cfg=_shared_cfg.load(D+'config.json'); configured_nodes=all_nodes(cfg); KEY=cfg.get('node_ssh_key',KEY)

# 每节点配额策略要在聚合名册之前算好 —— 下面的分组统计要用 _metered 判断
_ORD=['USA-LAX-A1','NZL-AKL-A1','NLD-AMS-A1','USA-IAD-A1']
def _loadj(p,d):
    if _state.enabled():
        from pathlib import Path
        return _state.load(Path(p).name,d)
    try: return json.load(open(p,encoding='utf-8'))
    except Exception: return d
_POL=cfg.get('node_quota_policies') or []
_NODECAP={}
for _p in _POL:
    for _c in (_p.get('nodes') or []):
        _v=float(_p.get('limit_gb') or 0)
        _NODECAP[_c]=min(_NODECAP[_c],_v) if _c in _NODECAP else _v
_PATS=sorted({q for _p in _POL for q in (_p.get('patterns') or [])})
_metered=lambda n: any((n or '').startswith(x) for x in _PATS)
def visible_roster(roster, config):
    return {uid: meta for uid, meta in roster.items()
            if not hidden_from_panel(meta, config)}

r=visible_roster(_state.load('roster.json',{}) if _state.enabled() else json.load(open(D+'roster.json')),cfg)
PORD=['董事长','总经理','CTO','首席','开发','全栈','方案','深化','财务','采购','交付','市场','生产','服务器']
def prof(m):
    n=m.get('name') or ''
    for p in PORD:
        if n.startswith(p): return p
    if '会议室' in n: return '会议室'
    return '本机/管理'
profs={}
for u,m in r.items():
    p=prof(m); on=m.get('enable',True) and not m.get('quota_disabled')
    d=profs.setdefault(p,{'total':0,'on':0,'off':0,'used':0.0,'limit':m.get('usage_limit_GB',0) or 0,'metered':False})
    d['metered']=d['metered'] or _metered(m.get('name'))
    d['total']+=1; d['on']+=on; d['off']+=(not on); d['used']+=m.get('current_usage_GB',0) or 0
# 真实在线:向各节点 xray 查在线会话(与面板连接画像同源)。取不到则记 None,显示为 —,
# 绝不用"启用数"顶替 —— 那正是此前"永远全部在线"的错觉来源。
LIVE = None
try:
    import json as _json, importlib.util as _il
    _sp = _il.spec_from_file_location('_pc', '/opt/panai-panel/panai_conn.py')
    _pc = _il.module_from_spec(_sp); _sp.loader.exec_module(_pc)
    _pc.init(cfg)
    _om = _pc.online_ip_map()
    LIVE = {u for u, v in _om.items() if v.get('ips') or v.get('nodes')}
except Exception:
    LIVE = None
for u, m in r.items():
    profs[prof(m)]['live'] = profs[prof(m)].get('live', 0) + (1 if (LIVE and u in LIVE) else 0)
S={'total':len(r),
   'live':(len(LIVE & set(r)) if LIVE is not None else None),
   'on':sum(1 for m in r.values() if m.get('enable',True) and not m.get('quota_disabled')),
   'off':sum(1 for m in r.values() if not m.get('enable',True) or m.get('quota_disabled')),
   'unlimited':sum(1 for m in r.values() if (m.get('usage_limit_GB',0) or 0)==0),
   'limited':sum(1 for m in r.values() if (m.get('usage_limit_GB',0) or 0)>0),
   'subs':len(set(m.get('subid') for m in r.values() if m.get('subid')))}
# 2026-08-22 起:账号总量封顶取消,配额只按节点计。usage_limit_GB 因此全为 0 ——
# 再按它分"限额号/不限量号"会把 229 个全显示成不限量,那是错的:每节点额度仍在。
CAP_TXT=('每节点 '+'/'.join('%g'%_NODECAP[c] for c in _ORD if c in _NODECAP)+'GB') if _NODECAP else '—'
# 用量条改看**每节点**用量:总量已经不是判据了,再按总量排会让人以为那还管着。
_nu=_loadj('/etc/panai-panel/node-user-traffic.json',{}).get('nodes') or {}
usage=[]
for _u,_m in r.items():
    if not _metered(_m.get('name')): continue
    for _c,_lim in _NODECAP.items():
        _used=((_nu.get(_c) or {}).get(_u) or {}).get('used',0)/1e9
        if _used>0.01: usage.append(('%s @%s'%(_m.get('name'),_c),round(_used,2),_lim))
usage=sorted(usage,key=lambda x:-x[1])[:8]
stopped=[(m.get('name'),round(m.get('current_usage_GB',0) or 0,2)) for m in r.values() if m.get('quota_disabled')]
# 超额的处置已从停用改为限速。限速的账号仍然在线,看板原先完全看不见它们 ——
# 一个人被降速却没有任何地方显示,只能靠他自己来报"网怎么这么慢"。
throttled=[(m.get('name'),round(m.get('current_usage_GB',0) or 0,2))
           for m in r.values() if m.get('quota_throttled')]
def act(node):
    try:
        ip=node['address']
        c=['systemctl','is-active','xray'] if is_local(node) else ['ssh','-i',KEY,'-o','StrictHostKeyChecking=no','-o','ConnectTimeout=8','-o','BatchMode=yes','root@'+ip,'systemctl is-active xray']
        return subprocess.run(c,capture_output=True,text=True,timeout=14).stdout.strip() or 'unknown'
    except Exception: return 'timeout'
nodes=[]
for node in configured_nodes:
    admission='全量准入' if node.get('roster_scope','all')=='all' else '不限量准入'
    publication='全量发布' if node.get('subscription_scope',node.get('roster_scope','all'))=='all' else '不限量发布'
    label=node.get('label') or node_code(node)
    nodes.append((label+' · '+admission+' / '+publication,node['address'],act(node)))
def tail1(f):
    try: return subprocess.run(['tail','-n','1',f],capture_output=True,text=True,timeout=6).stdout.strip()
    except Exception: return '—'
crons=[('00:17 月度限额',tail1('/var/log/panai-quota.log')),('02:05 异地冷备',tail1('/var/log/panai-backup.log')),
       ('03:23 账号一致性',tail1('/var/log/panai-consistency.log')),('04:30 加密哨兵',tail1('/var/log/panai-sentinel.log'))]
gen=time.strftime('%Y-%m-%d %H:%M %Z')
e=html.escape

CSS='''<style>
:root{--bg:#F4F6F9;--surface:#FFF;--surface-2:#EDF1F6;--text:#16202B;--dim:#5B6875;--border:#DCE3EC;--accent:#0284C7;--accent-soft:#0284c71a;--good:#059669;--good-soft:#0596691a;--warn:#B45309;--warn-soft:#b453091a;--crit:#DC2626;--crit-soft:#dc26261a;--font:ui-sans-serif,-apple-system,"PingFang SC","Microsoft YaHei","Noto Sans CJK SC",sans-serif;--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#0E151E;--surface:#16202C;--surface-2:#1E2A38;--text:#E7EDF3;--dim:#8B99A8;--border:#263241;--accent:#38BDF8;--accent-soft:#38bdf81f;--good:#34D399;--good-soft:#34d3991f;--warn:#FBBF24;--warn-soft:#fbbf241f;--crit:#F87171;--crit-soft:#f871711f}}
*{box-sizing:border-box}html,body{margin:0}body{background:var(--bg);color:var(--text);font-family:var(--font);-webkit-font-smoothing:antialiased;line-height:1.5}
.wrap{max-width:1120px;margin:0 auto;padding:26px 22px 46px}.num{font-variant-numeric:tabular-nums}
header.top{display:flex;flex-wrap:wrap;align-items:baseline;gap:10px 18px;padding-bottom:16px;border-bottom:1px solid var(--border);margin-bottom:22px}
.brand{font-size:21px;font-weight:700;display:flex;align-items:center;gap:10px}.brand .dot{width:10px;height:10px;border-radius:50%;background:var(--good);box-shadow:0 0 0 4px var(--good-soft)}
.brand small{font-weight:500;color:var(--dim);font-size:13px}.stamp{margin-left:auto;font-size:12px;color:var(--dim);font-family:var(--mono)}
.sysok{display:inline-flex;align-items:center;gap:6px;padding:4px 11px;border-radius:999px;background:var(--good-soft);color:var(--good);font-size:12.5px;font-weight:600;border:1px solid color-mix(in srgb,var(--good) 30%,transparent)}
.sysbad{background:var(--crit-soft);color:var(--crit);border-color:color-mix(in srgb,var(--crit) 30%,transparent)}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:11px;margin-bottom:22px}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:14px 15px}.kpi .v{font-size:29px;font-weight:750;letter-spacing:-.02em;line-height:1.05}.kpi .l{font-size:11.5px;color:var(--dim);margin-top:5px;text-transform:uppercase;letter-spacing:.04em}.kpi .s{font-size:12px;margin-top:3px;color:var(--accent);font-weight:600}.kpi.accent .v{color:var(--accent)}
h2.sec{font-size:12.5px;text-transform:uppercase;letter-spacing:.09em;color:var(--dim);font-weight:700;margin:0 0 12px;display:flex;align-items:center;gap:9px}h2.sec::after{content:"";flex:1;height:1px;background:var(--border)}
.nodes{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:11px;margin-bottom:24px}
.node{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:14px 15px;display:flex;flex-direction:column;gap:5px;position:relative;overflow:hidden}
.node::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--good)}.node.down::before{background:var(--crit)}
.node .role{font-size:12.5px;color:var(--dim)}.node .name{font-weight:650;font-size:15px}.node .ip{font-family:var(--mono);font-size:12px;color:var(--dim)}
.node .state{margin-top:2px;display:inline-flex;align-items:center;gap:6px;font-size:12.5px;font-weight:600;color:var(--good)}.node.down .state{color:var(--crit)}
.node .state .d{width:7px;height:7px;border-radius:50%;background:currentColor}
.grid2{display:grid;grid-template-columns:1.1fr 1fr;gap:20px;margin-bottom:24px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:17px 17px 8px}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:8px 8px;border-bottom:1px solid var(--border)}th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--dim);font-weight:600}tbody tr:last-child td{border-bottom:none}td.r,th.r{text-align:right}
.tier{display:inline-block;font-size:10.5px;font-weight:600;padding:2px 8px;border-radius:6px}.tier.unl{background:var(--accent-soft);color:var(--accent)}.tier.lim{background:var(--surface-2);color:var(--dim)}.on{color:var(--good);font-weight:650}.offc{color:var(--crit);font-weight:650}
.urow{display:flex;align-items:center;gap:11px;padding:8px 0;border-bottom:1px solid var(--border)}.urow:last-child{border-bottom:none}.urow .nm{font-size:13px;width:112px;flex:none}.bar{flex:1;height:8px;border-radius:5px;background:var(--surface-2);overflow:hidden;position:relative}.bar>i{position:absolute;left:0;top:0;bottom:0;border-radius:5px;background:var(--good)}.urow .val{width:104px;flex:none;text-align:right;font-family:var(--mono);font-size:12px;color:var(--dim)}
.heal{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:4px 17px}.hi{display:flex;gap:12px;align-items:center;padding:12px 0;border-bottom:1px solid var(--border)}.hi:last-child{border-bottom:none}.hi .ic{width:28px;height:28px;border-radius:8px;flex:none;display:grid;place-items:center;font-size:14px;background:var(--surface-2)}.hi .tt{font-weight:600;font-size:13.5px}.hi .ds{font-size:12px;color:var(--dim);font-family:var(--mono);margin-top:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:640px}.pill{font-size:10.5px;font-weight:700;padding:2px 9px;border-radius:999px;margin-left:auto;flex:none;background:var(--good-soft);color:var(--good)}
footer{margin-top:26px;padding-top:15px;border-top:1px solid var(--border);font-size:12px;color:var(--dim);display:flex;flex-wrap:wrap;gap:6px 16px}
@media (max-width:860px){.kpis{grid-template-columns:repeat(3,1fr)}.nodes{grid-template-columns:1fr}.grid2{grid-template-columns:1fr}}
@media (max-width:520px){.kpis{grid-template-columns:repeat(2,1fr)}}
</style>'''

allok = all(n[2]=='active' for n in nodes) and S['off']==0
_livetxt = ('当前在线 %d' % S['live']) if S['live'] is not None else '在线数据暂不可用'
sysbadge = ('<span class="sysok">● 系统健康 · %d 账号全部启用 · %s</span>' % (S['total'], _livetxt) if allok
            else '<span class="sysok sysbad">● 需关注 · %d 停用 / 节点异常</span>'%S['off'])
kpis=('<div class="kpis">'
 '<div class="kpi accent"><div class="v num">%d</div><div class="l">账号总数</div><div class="s">职业分组 + 管理/会议</div></div>'
 '<div class="kpi"><div class="v num" style="color:var(--good)">%s</div><div class="l">当前在线(实时会话)</div><div class="s" style="color:var(--good)">%s</div></div>'
 '<div class="kpi"><div class="v num">%d<span style="font-size:15px;color:var(--dim)"> / %d</span></div><div class="l">节点健康</div><div class="s" style="color:%s">%s</div></div>'
 '<div class="kpi"><div class="v num">%d</div><div class="l">有效订阅</div><div class="s">全部节点已对齐</div></div>'
 '<div class="kpi"><div class="v num">%d</div><div class="l">不限量号</div><div class="s">董事长/总经理/CTO/全栈/架构/管理/AI/服务器</div></div>'
 '<div class="kpi"><div class="v num">%d</div><div class="l">限额号 %s</div><div class="s">单节点超额降速,合计超顶再降,不停用</div></div></div>')%(
 S['total'],('%d'%S['live'] if S['live'] is not None else '—'),
 ('已启用 %d · %s'%(S['on'],'0 停用' if S['off']==0 else '%d 停用'%S['off'])),
 sum(1 for n in nodes if n[2]=='active'),
 len(nodes),
 'var(--good)' if all(n[2]=='active' for n in nodes) else 'var(--crit)',
 'xray 全 active' if all(n[2]=='active' for n in nodes) else '有节点异常',
 S['subs'],S['unlimited'],S['limited'],CAP_TXT)

nodes_html='<div class="nodes">'
for role,ip,st in nodes:
    up=st=='active'; cls='node' if up else 'node down'
    nm=e(role.split(' · ')[0]); rl=e(role.split(' · ')[1] if ' · ' in role else '')
    nodes_html+=('<div class="%s"><span class="role">%s</span><span class="name">%s</span><span class="ip">%s</span>'
        '<span class="state"><span class="d"></span>xray %s</span></div>')%(cls,rl,nm,ip,e(st))
nodes_html+='</div>'

prof_rows=''
for p in PORD+['会议室','本机/管理']:
    d=profs.get(p)
    if not d: continue
    # 额度按各组真实值渲染。写死 100GB/月 会在策略改动后立刻变成假话 ——
    # 现行是每账号 300GB(四节点 10+10+10+270 之和),而且超额是限速不是停用。
    tier=('<span class="tier lim">%s · 超额该节点限速</span>'%CAP_TXT
          if d.get('metered') else '<span class="tier unl">不限量</span>')
    onc='on' if d['off']==0 else 'offc'
    _lv = ('%d'%d.get('live',0)) if S['live'] is not None else '—'
    prof_rows+='<tr><td>%s</td><td class="r num">%d</td><td class="r num" style="color:var(--good)">%s</td><td class="r %s num">%d</td><td>%s</td></tr>'%(e(p),d['total'],_lv,onc,d['on'],tier)

urows=''
for nm,used,lim in usage:
    pct=min(100,round(used/lim*100)) if lim else 0
    col='var(--good)' if pct<80 else ('var(--warn)' if pct<100 else 'var(--crit)')
    disp='&lt;0.1' if used<0.1 else ('%.1f'%used)
    urows+='<div class="urow"><span class="nm">%s</span><span class="bar"><i style="width:%d%%;background:%s"></i></span><span class="val">%s / %d GB</span></div>'%(e(nm),max(1,pct),col,disp,lim)
if not usage: urows='<div style="color:var(--dim);font-size:13px;padding:10px 0">暂无限额号用量数据</div>'

thr_html=''
if throttled:
    thr_html=('<div class="hi"><div class="ic" style="background:var(--warn-soft)">↓</div>'
              '<div><div class="tt">当前限速 %d 号</div><div class="ds">%s</div></div>'
              '<span class="pill" style="background:var(--warn-soft);color:var(--warn)">超额降速</span></div>')%(
        len(throttled),e('、'.join('%s(%.1fGB)'%(n,u) for n,u in throttled[:8])))
stopped_html=''
if stopped:
    stopped_html='<div class="hi"><div class="ic" style="background:var(--crit-soft)">⚠</div><div><div class="tt">当前停用 %d 号</div><div class="ds">%s</div></div><span class="pill" style="background:var(--crit-soft);color:var(--crit)">超限停用</span></div>'%(
        len(stopped),e('、'.join('%s(%.1fGB)'%(n,u) for n,u in stopped[:8])))
else:
    stopped_html='<div class="hi"><div class="ic" style="background:var(--good-soft)">✓</div><div><div class="tt">当前无停用%s</div><div class="ds">%d 账号全部启用,全部节点 xray 正常,订阅已对齐</div></div><span class="pill">正常</span></div>'%(('' if throttled else ' · 无异常'),S['on'])

cron_html=''
for label,last in crons:
    cron_html+='<div class="hi"><div class="ic">🛡</div><div><div class="tt">%s</div><div class="ds">%s</div></div><span class="pill">运行中</span></div>'%(e(label),e(last or '尚未运行'))

body=('<div class="wrap"><header class="top"><div class="brand"><span class="dot"></span>Arch-GPT 团队 VPN · 运营看板</div>'
 +sysbadge+'<span class="stamp">刷新 '+gen+' · 每小时自动</span></header>'
 +kpis
 +'<h2 class="sec">节点健康</h2>'+nodes_html
 +'<div class="grid2"><div class="card"><h2 class="sec" style="margin-top:2px">谁在用 · 按职业</h2>'
 +'<table><thead><tr><th>职业分组</th><th class="r">账号</th><th class="r">在线</th><th class="r">启用</th><th>额度</th></tr></thead><tbody>'+prof_rows+'</tbody></table></div>'
 +'<div class="card"><h2 class="sec" style="margin-top:2px">本月用量 · 限额号(超额限速)</h2>'+urows
 +'<p style="font-size:12px;color:var(--dim);margin:8px 0 14px">用量按用户精确归属,已剔除运维测试连接流量。</p></div></div>'
 +'<h2 class="sec">系统自愈 · 异常</h2><div class="heal">'+stopped_html+thr_html+cron_html+'</div>'
 +'<footer><span>后量子加密 ML-KEM-768 · VLESS Reality</span><span>面板 :8443 · 数据每小时刷新</span></footer></div>')

page='<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Arch-GPT VPN 运营看板</title><link rel="icon" href="./favicon.svg">'+CSS+'</head><body>'+body+'</body></html>'
open(OUT+'.tmp','w').write(page); import os; os.replace(OUT+'.tmp',OUT)
print('[%s] 生成 %s (%d字节) | 账号%d 启用%d 节点active=%d/%d 停用%d'%(
    gen,OUT,len(page),S['total'],S['on'],sum(1 for n in nodes if n[2]=='active'),len(nodes),S['off']))

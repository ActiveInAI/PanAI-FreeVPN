// PanAI-FreeVPN — 设备与连接(运维核心页)
// Copyright (C) 2021 PanAI
//
// 一屏掌握"谁、用什么设备、从哪里、连在哪个节点",并就地处置:
// 一键下线 / 停用恢复 / 封禁解封 IP。
import { Fragment, useMemo, useState } from 'react';
import { maskClientName } from '../lib/clientLabel';
import {
  Box, Card, CardContent, Typography, Table, TableBody, TableCell, TableContainer,
  TableHead, TablePagination,
  TableRow, Chip, IconButton, Tooltip, Collapse, Stack, TextField, InputAdornment,
  Button, Alert, AlertTitle, LinearProgress, Snackbar, Dialog, DialogTitle,
  DialogContent, DialogContentText, DialogActions,
} from '@mui/material';
import KeyboardArrowDownIcon from '@mui/icons-material/KeyboardArrowDown';
import KeyboardArrowRightIcon from '@mui/icons-material/KeyboardArrowRight';
import LogoutRoundedIcon from '@mui/icons-material/LogoutRounded';
import BlockRoundedIcon from '@mui/icons-material/BlockRounded';
import LockOpenRoundedIcon from '@mui/icons-material/LockOpenRounded';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import PauseRoundedIcon from '@mui/icons-material/PauseRounded';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import MyLocationRoundedIcon from '@mui/icons-material/MyLocationRounded';
import { useCanWrite,
  useConnections, useKick, useSetEnable, useBlockIp, useUnblockIp, useLocInvite,
  type ConnUser, type ConnIp,
} from '../lib/api';

const EMPTY_USERS: ConnUser[] = [];

function ago(ts?: number) {
  if (!ts) return '—';
  const s = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (s < 60) return `${s} 秒前`;
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return `${Math.floor(s / 86400)} 天前`;
}

// 归属地一行。**用 isp_short,绝不用 isp。**
// isp 是 IPtoASN 的机构名原串,带着公司注册地址:AS4134 的原串是
// "CHINANET-BACKBONE No.31,Jin-rong Street"(中国电信北京金融街 31 号的
// 登记地址),全国每一个电信 IP 都是这一串。原来这里拼的是 isp,于是
// 广东的 IP 在面板上显示成 Jin-rong Street,两个不同设备看起来在同一条街。
function place(ip: ConnIp) {
  const g = ip.geo;
  if (!g) return '—';
  return [g.cc, g.city, g.isp_short].filter(Boolean).join(' · ') || '—';
}

// IP 反查坐标的精度说明,挂在 tooltip 上。这里**不显示经纬度数字** ——
// IP 库给的是城市质心,写成小数会被当成米级读。要米级看 loc_fix。
function placeHint(ip: ConnIp) {
  const g = ip.geo;
  if (!g) return '';
  const prec = { city: 'IP 估算 ±5~50km', province: 'IP 估算 ±100~300km', none: 'IP 无坐标' }[
    g.geo_precision ?? 'none'
  ];
  return [g.net_label, prec, g.coord_note].filter(Boolean).join(' · ');
}

// 客户遍布全球、经常出差,IP 反查对他们毫无参考价值 —— 所以这里显示的
// 是**设备自报的卫星定位**,与上面那列 IP 估算是两个来源,单独一行标注。
//
// 三种状态必须长得不一样,因为处置完全不同:
//   已达标  → 有坐标,±50m 内
//   未达标  → 客户点了但没到 50m;按 reason 给出该让他做什么
//   未验证  → 客户根本没点过,要催
function LocFix({ fix, attempt }: {
  fix: ConnUser['loc_fix']; attempt: ConnUser['loc_attempt'];
}) {
  if (fix) {
    return (
      <Tooltip title={`设备自报的卫星定位,不可验证(可被模拟定位伪造)。${ago(fix.ts)}采集，${Math.round(fix.accuracy_m)} 米内。仅供归属核对，不作停用/限速依据。`}>
        <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75, ml: 1 }}>
          <Chip size="small" color="success" label={`卫星定位 ±${Math.round(fix.accuracy_m)}m`} />
          <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>
            {fix.lat.toFixed(5)}, {fix.lon.toFixed(5)}
          </Typography>
          <Typography variant="caption" sx={{ color: 'text.secondary' }}>自报 · {ago(fix.ts)}</Typography>
        </Box>
      </Tooltip>
    );
  }
  if (attempt) {
    // 坐标没入库(后端 ACCEPT_MAX_M 挡掉了),但要让运维看见"他试过、差多少、
    // 卡在哪一环" —— 否则这和"从没点过"在界面上完全一样。
    const why = {
      approximate: '只授予了「大致位置」，需指导客户开启「精确位置」',
      no_gnss: '走的是网络定位，没用上卫星，需改用手机在室外重试',
      converging: '卫星已在收敛，需到开阔处多等十几秒',
    }[attempt.reason] ?? attempt.reason;
    return (
      <Tooltip title={`已尝试 ${attempt.count} 次，最好 ±${Math.round(attempt.best_accuracy_m)} 米，未达 ±50 米故未入库。${why}。链接仍然有效，可直接重试。`}>
        <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75, ml: 1 }}>
          <Chip size="small" color="warning" variant="outlined"
            label={`未达标 最好 ±${Math.round(attempt.best_accuracy_m)}m`} />
          <Typography variant="caption" sx={{ color: 'text.secondary' }}>
            试过 {attempt.count} 次 · {ago(attempt.last_ts)}
          </Typography>
        </Box>
      </Tooltip>
    );
  }
  return (
    <Tooltip title="尚未做过位置验证。签发定位链接并让客户本人在手机上打开。">
      <Chip size="small" variant="outlined" label="未验证" sx={{ ml: 1 }} />
    </Tooltip>
  );
}

function clientLabel(ip: ConnIp) {
  const c = ip.client;
  if (!c?.app) return '—';
  return [maskClientName(c.app), c.os, c.version].filter(Boolean).join(' / ');
}

function thirdPartySources(user: ConnUser): ConnIp[] {
  const sources = new Map([...user.history, ...user.current].map((ip) => [ip.ip, ip]));
  return [...sources.values()].filter((ip) => !ip.own_node &&
    ['datacenter', 'proxy'].includes(ip.geo?.net_type ?? ''));
}

// 账号的全部可观测设备(来自订阅拉取的 UA):同一 app+版本+系统去重,
// 按出现次数排序。格式「app 版本 / 系统」。版本源里没有就不显示(如 V2RayTun
// 只带平台不带版本);系统家族来自 UA。这是「所有已连接设备」的可观测全集 ——
// 走静态配置、不拉订阅的设备(如本机 xray-client)与纯 VLESS 连接不带 UA,
// 协议上取不到,采集边界横幅已说明。
function deviceLabels(u: ConnUser): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const c of [...u.clients].filter((x) => x.kind === 'client')
    .sort((a, b) => (b.count ?? 0) - (a.count ?? 0))) {
    const label = [[maskClientName(c.app), c.version].filter(Boolean).join(' '), c.os]
      .filter(Boolean).join(' / ');
    if (!label || seen.has(label)) continue;
    seen.add(label);
    out.push(label);
  }
  return out;
}

function StatCard({ label, value, hint }: { label: string; value: React.ReactNode; hint?: string }) {
  return (
    <Card sx={{ flex: 1, minWidth: 160 }}>
      <CardContent>
        <Typography variant="body2" color="text.secondary">{label}</Typography>
        <Typography variant="h4" sx={{ fontWeight: 800, mt: 0.5 }}>{value}</Typography>
        {hint && <Typography variant="caption" color="text.secondary">{hint}</Typography>}
      </CardContent>
    </Card>
  );
}

function IpTable({ rows, title, onBlock, onUnblock }: {
  rows: ConnIp[]; title: string;
  onBlock: (ip: string) => void; onUnblock: (ip: string) => void;
}) {
  const canWrite = useCanWrite('block');
  if (!rows.length) return null;
  // 行多时给表体一个滚动区、钉住表头。**行本身一条不截** —— 截断过的表和
  // 表头那句「61 个历史 IP」互相矛盾,而界面上没有任何东西说它被截了。
  const scroll = rows.length > 20;
  return (
    <Box sx={{ mb: 2 }}>
      <Typography variant="subtitle2" sx={{ mb: 0.5, color: 'text.secondary' }}>
        {title} · {rows.length} 条
      </Typography>
      <TableContainer sx={scroll ? { maxHeight: 420 } : undefined}>
      <Table size="small" stickyHeader={scroll}>
        <TableHead>
          <TableRow>
            <TableCell>IP</TableCell>
            <TableCell>归属地 / ISP</TableCell>
            <TableCell>客户端 / 系统</TableCell>
            <TableCell>节点</TableCell>
            <TableCell>最近</TableCell>
            <TableCell align="right">操作</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.map((r) => (
            <TableRow key={r.ip + (r.node ?? '')}>
              <TableCell sx={{ fontFamily: 'monospace' }}>
                {r.ip}
                {r.online && <Chip size="small" color="success" label="在线" sx={{ ml: 1 }} />}
                {r.blocked && <Chip size="small" color="error" label="已封禁" sx={{ ml: 1 }} />}
              </TableCell>
              <TableCell>
                <Tooltip title={placeHint(r)}><span>{place(r)}</span></Tooltip>
                {['datacenter', 'proxy'].includes(r.geo?.net_type ?? '') &&
                  <Chip size="small" variant="outlined" sx={{ ml: 0.5 }}
                    label={r.geo?.net_label || (r.geo?.net_type === 'proxy' ? '代理来源' : '云机房来源')} />}
              </TableCell>
              <TableCell>{clientLabel(r)}</TableCell>
              <TableCell>{r.node || (r.nodes ?? []).join(', ') || '—'}</TableCell>
              <TableCell>{ago(r.last)}</TableCell>
              <TableCell align="right">
                {r.blocked ? (
                  <Tooltip title="解除封禁">
                    <IconButton size="small" disabled={!canWrite} onClick={() => onUnblock(r.ip)}>
                      <LockOpenRoundedIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                ) : (
                  <Tooltip title="封禁此 IP">
                    <IconButton size="small" color="error" disabled={!canWrite} onClick={() => onBlock(r.ip)}>
                      <BlockRoundedIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      </TableContainer>
    </Box>
  );
}

export default function Devices() {
  const canWrite = useCanWrite('account');
  const canOperate = useCanWrite();
  const { data, isLoading, isError, error } = useConnections();
  const kick = useKick();
  const locInvite = useLocInvite();
  const setEnable = useSetEnable();
  const blockIp = useBlockIp();
  const unblockIp = useUnblockIp();

  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(25);
  const [toast, setToast] = useState('');
  const [confirm, setConfirm] = useState<{ title: string; body: string; run: () => void } | null>(null);
  // 签发出来的一次性定位链接。放弹窗而不是 toast —— 它要被手动复制转发,
  // toast 会自己消失,复制不到。
  const [locLink, setLocLink] = useState<{ name: string; url: string; ttl: number } | null>(null);

  const users = data?.users ?? EMPTY_USERS;
  const filtered = useMemo(() => {
    const k = q.trim().toLowerCase();
    if (!k) return users;
    return users.filter((u) =>
      [u.name, u.owner, u.device, u.role, u.comment, u.uuid,
       ...u.current.map((c) => c.ip), ...u.clients.map((c) => maskClientName(c.app))]
       .concat([...u.history, ...u.current].flatMap((ip) =>
         [ip.geo?.isp_short, ip.geo?.isp, ip.geo?.net_label]))
        .filter(Boolean).some((v) => String(v).toLowerCase().includes(k)));
  }, [users, q]);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(filtered.length / rowsPerPage) - 1));
  const visibleUsers = filtered.slice(currentPage * rowsPerPage, (currentPage + 1) * rowsPerPage);

  const onlineUsers = users.filter((u) => u.online).length;
  const onlineIps = users.reduce((n, u) => n + u.online_count, 0);
  const blockedCount = Object.keys(data?.blocks ?? {}).length;

  const act = (title: string, body: string, run: () => void) => setConfirm({ title, body, run });

  return (
    <Box>
      {isLoading && <LinearProgress sx={{ mb: 2 }} />}
      {isError && (
        <Alert severity="error" sx={{ mb: 2 }}>
          连接画像读取失败：{(error as Error)?.message}
        </Alert>
      )}

      <Stack direction="row" spacing={2} sx={{ mb: 2, flexWrap: 'wrap', gap: 2 }}>
        <StatCard label="在线用户" value={onlineUsers} hint={`共 ${users.length} 个账号`} />
        <StatCard label="在线连接 IP" value={onlineIps} hint="按账号累计，IP 数不等于设备数" />
        <StatCard label="已封禁 IP" value={blockedCount} />
        <StatCard label="数据时间" value={ago(data?.generated)} hint="每 60 秒自动刷新" />
      </Stack>

      {data?.unavailable && (
        <Alert severity="info" icon={<InfoOutlinedIcon />} sx={{ mb: 2 }}>
          <AlertTitle>采集边界(物理/协议限制,非配置缺失)</AlertTitle>
          {Object.entries(data.unavailable).map(([k, v]) => (
            <Typography key={k} variant="caption" component="div">· {v}</Typography>
          ))}
        </Alert>
      )}

      <Card>
        <CardContent>
          <TextField
            fullWidth size="small" type="search" label="搜索账号、归属、设备、IP 或客户端"
            value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }}
            slotProps={{ input: { startAdornment: (
              <InputAdornment position="start"><SearchRoundedIcon fontSize="small" /></InputAdornment>
            ) } }}
            sx={{ mb: 2 }}
          />
          <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ width: 40 }} />
                <TableCell>账号</TableCell>
                <TableCell>设备 / 类型</TableCell>
                <TableCell>归属人</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>在线 IP</TableCell>
                <TableCell align="right">
                  <Tooltip title="历史和当前在线的来源 IP 合并去重，不代表设备数量">
                    <span>历史 IP 数</span>
                  </Tooltip>
                </TableCell>
                <TableCell>所在节点</TableCell>
                <TableCell>客户端</TableCell>
                <TableCell align="right">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {visibleUsers.map((u: ConnUser) => {
                const expanded = open === u.uuid;
                const devices = deviceLabels(u);
                return (
                  <Fragment key={u.uuid}>
                    <TableRow hover>
                      <TableCell>
                        <IconButton size="small" aria-expanded={expanded} aria-label={expanded ? '收起连接详情' : '展开连接详情'}
                          onClick={() => setOpen(expanded ? null : u.uuid)}>
                          {expanded ? <KeyboardArrowDownIcon /> : <KeyboardArrowRightIcon />}
                        </IconButton>
                      </TableCell>
                      <TableCell sx={{ whiteSpace: 'nowrap' }}>
                        <Typography sx={{ fontWeight: 600 }}>{u.name}</Typography>
                      </TableCell>
                      <TableCell sx={{ minWidth: 112 }}>
                        {u.device || (u.kind === 'device' ? '独立设备' : u.kind === 'shared' ? '共享账号' : '—')}
                        <Box><LocFix fix={u.loc_fix} attempt={u.loc_attempt} /></Box>
                      </TableCell>
                      <TableCell sx={{ whiteSpace: 'nowrap' }}>{u.owner || '—'}</TableCell>
                      <TableCell>
                        {!u.enable
                          ? <Chip size="small" color="warning" label="已停用" />
                          : u.online
                            ? <Chip size="small" color="success" label="在线" />
                            : <Chip size="small" variant="outlined" label="离线" />}
                      </TableCell>
                      <TableCell>
                        {u.online_count > 0 ? `${u.online_count} 个` : '—'}
                        {u.max_ips > 0 && (
                          <Typography variant="caption" color="text.secondary"> / 上限 {u.max_ips}</Typography>
                        )}
                      </TableCell>
                      <TableCell align="right">
                        <Button size="small" aria-expanded={expanded} aria-label={`查看历史 IP，${u.ip_total ?? '未知'} 个`}
                          onClick={() => setOpen(expanded ? null : u.uuid)}>
                          {u.ip_total ?? '—'}
                        </Button>
                      </TableCell>
                      <TableCell>{u.online_nodes?.join(', ') || '—'}</TableCell>
                      <TableCell>
                        {devices.length === 0 ? '—' : (
                          <Stack direction="row" spacing={0.5} sx={{ flexWrap: 'wrap', gap: 0.5 }}>
                            {devices.map((d) => (
                              <Chip key={d} size="small" variant="outlined" label={d} />
                            ))}
                          </Stack>
                        )}
                      </TableCell>
                      <TableCell align="right">
                        <Tooltip title="签发一次性定位链接(本人打开并授权后,面板才有 ±10m 真实坐标)">
                          <IconButton size="small" disabled={!canOperate} onClick={() => locInvite.mutate(u.uuid, {
                            onSuccess: (d) => d.url
                              ? setLocLink({ name: u.name, url: d.url, ttl: d.ttl })
                              : setToast('未配置 sub_base,无法生成链接'),
                            onError: (e) => setToast(`签发失败:${(e as Error).message}`),
                          })}>
                            <MyLocationRoundedIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                        <Tooltip title="一键下线(断开当前全部连接)">
                          <span>
                            <IconButton size="small" disabled={!canOperate || !u.online}
                              onClick={() => act('一键下线',
                                `将断开【${u.name}】当前全部连接。账号仍可重新连接，如需彻底阻断请改用“停用”。`,
                                () => kick.mutate(u.uuid, {
                                  onSuccess: () => setToast(`已下线:${u.name}`),
                                  onError: (e) => setToast(`下线失败:${(e as Error).message}`),
                                }))}>
                              <LogoutRoundedIcon fontSize="small" />
                            </IconButton>
                          </span>
                        </Tooltip>
                        {u.enable ? (
                          <Tooltip title="停用(禁止再连接)">
                            <IconButton size="small" color="warning"
                              disabled={!canWrite} onClick={() => act('停用账号',
                                `【${u.name}】将无法再建立任何连接，直到你恢复它。`,
                                () => setEnable.mutate({ uuid: u.uuid, enable: false },
                                  { onSuccess: () => setToast(`已停用:${u.name}`),
                                    onError: (e) => setToast(`停用失败:${(e as Error).message}`) }))}>
                              <PauseRoundedIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        ) : (
                          <Tooltip title="恢复上线">
                            <IconButton size="small" color="success"
                              disabled={!canWrite} onClick={() => setEnable.mutate({ uuid: u.uuid, enable: true },
                                { onSuccess: () => setToast(`已恢复:${u.name}`),
                                  onError: (e) => setToast(`恢复失败:${(e as Error).message}`) })}>
                              <PlayArrowRoundedIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        )}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell colSpan={10} sx={{ py: 0, border: 0 }}>
                        <Collapse in={expanded} unmountOnExit>
                          <Box sx={{ py: 2 }}>
                            <IpTable title="第三方云/代理来源" rows={thirdPartySources(u)}
                              onBlock={(ip) => act('封禁 IP', `确认封禁 ${ip}？`,
                                () => blockIp.mutate({ ip, uuid: u.uuid, reason: '面板手动封禁' }))}
                              onUnblock={(ip) => unblockIp.mutate(ip)} />
                            <IpTable title="当前在线连接" rows={u.current}
                              onBlock={(ip) => act('封禁 IP',
                                `封禁 ${ip} 后，来自该地址的连接会被防火墙丢弃。`,
                                () => blockIp.mutate({ ip, uuid: u.uuid, reason: '面板手动封禁' },
                                  { onSuccess: () => setToast(`已封禁 ${ip}`),
                                    onError: (e) => setToast(`封禁失败:${(e as Error).message}`) }))}
                              onUnblock={(ip) => unblockIp.mutate(ip,
                                { onSuccess: () => setToast(`已解封 ${ip}`),
                                  onError: (e) => setToast(`解封失败:${(e as Error).message}`) })} />
                            <IpTable title="历史连接" rows={u.history}
                              onBlock={(ip) => act('封禁 IP',
                                `封禁 ${ip} 后，来自该地址的连接会被防火墙丢弃。`,
                                () => blockIp.mutate({ ip, uuid: u.uuid, reason: '面板手动封禁' },
                                  { onSuccess: () => setToast(`已封禁 ${ip}`),
                                    onError: (e) => setToast(`封禁失败:${(e as Error).message}`) }))}
                              onUnblock={(ip) => unblockIp.mutate(ip,
                                { onSuccess: () => setToast(`已解封 ${ip}`),
                                  onError: (e) => setToast(`解封失败:${(e as Error).message}`) })} />
                            {u.clients.length > 0 && (
                              <Box>
                                <Typography variant="subtitle2" sx={{ mb: 0.5, color: 'text.secondary' }}>
                                  客户端指纹(来自订阅拉取的 User-Agent)
                                </Typography>
                                <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', gap: 1 }}>
                                  {u.clients.slice(0, 12).map((c) => (
                                    <Chip key={c.ua} size="small" variant="outlined"
                                      label={`${maskClientName(c.app)}${c.os ? ' / ' + c.os : ''}${c.version ? ' ' + c.version : ''} · ${c.count} 次`} />
                                  ))}
                                </Stack>
                              </Box>
                            )}
                          </Box>
                        </Collapse>
                      </TableCell>
                    </TableRow>
                  </Fragment>
                );
              })}
            </TableBody>
          </Table>
          </Box>
          <TablePagination component="div" count={filtered.length} page={currentPage}
            rowsPerPage={rowsPerPage} rowsPerPageOptions={[25, 50, 100]}
            onPageChange={(_, next) => setPage(next)}
            onRowsPerPageChange={(e) => { setRowsPerPage(Number(e.target.value)); setPage(0); }}
            labelRowsPerPage="每页"
            labelDisplayedRows={({ from, to, count }) => `${from}–${to} / ${count}`}
            getItemAriaLabel={(type) => ({ first: '首页', last: '末页', next: '下一页', previous: '上一页' })[type]} />
          {!isLoading && !filtered.length && (
            <Typography sx={{ p: 3, textAlign: 'center' }} color="text.secondary">没有匹配的记录</Typography>
          )}
        </CardContent>
      </Card>

      <Dialog open={!!confirm} onClose={() => setConfirm(null)}>
        <DialogTitle>{confirm?.title}</DialogTitle>
        <DialogContent><DialogContentText>{confirm?.body}</DialogContentText></DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirm(null)}>取消</Button>
          <Button variant="contained" color="warning"
            disabled={!canWrite} onClick={() => { confirm?.run(); setConfirm(null); }}>确认执行</Button>
        </DialogActions>
      </Dialog>

      <Dialog open={!!locLink} onClose={() => setLocLink(null)} fullWidth maxWidth="sm">
        <DialogTitle>定位链接 · {locLink?.name}</DialogTitle>
        <DialogContent>
          <DialogContentText component="div">
            把这条链接发给客户本人，请他<b>用手机浏览器、在室外或窗边</b>打开并允许定位。
            页面为中英双语。
            <ul style={{ paddingLeft: 20 }}>
              <li>有效期 {Math.round((locLink?.ttl ?? 0) / 3600)} 小时（客户跨时区，链接多半隔几小时才点开）</li>
              <li><b>只有 ±50m 以内才入库</b>；达不到的不保存，但会记一笔“未达标”并提示客户怎么做</li>
              <li><b>未达标不消耗链接</b>，客户走到室外可用同一条链接直接重试；验证成功后才失效</li>
              <li>若客户系统只授予「大致位置」（iOS/Android 可只给约 1–3km），页面会当场识别并<b>指导他开启「精确位置」</b>——这一档再等多久也到不了 50m</li>
              <li>坐标为<b>设备自报、不可验证</b>，只作归属核对，不作停用/限速依据</li>
            </ul>
          </DialogContentText>
          <TextField fullWidth size="small" value={locLink?.url ?? ''}
            slotProps={{ htmlInput: { readOnly: true, style: { fontFamily: 'monospace', fontSize: 13 } } }}
            onFocus={(e) => e.target.select()} sx={{ mt: 1 }} />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => {
            if (locLink?.url) navigator.clipboard?.writeText(locLink.url)
              .then(() => setToast('链接已复制'))
              .catch(() => setToast('复制失败，请手动选中复制'));
          }}>复制链接</Button>
          <Button onClick={() => setLocLink(null)}>关闭</Button>
        </DialogActions>
      </Dialog>

      <Snackbar open={!!toast} autoHideDuration={3000} onClose={() => setToast('')}
        message={toast} anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }} />
    </Box>
  );
}

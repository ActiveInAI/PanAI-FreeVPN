// PanAI-FreeVPN — 安全审计
// Copyright (C) 2021 PanAI
//
// 三个分区:
//   订阅拉取审计   谁在什么时间、从哪个 IP、用什么客户端取走了订阅(含被白名单拦截的)
//   绑定画像与违规 每条订阅的基线国家/客户端,以及偏离基线的拉取(高危=疑似外泄)
//   IP 黑名单      当前被封禁的地址
import { useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { maskClientName } from '../lib/clientLabel';
import {
  Box, Card, CardContent, Typography, Tabs, Tab, Table, TableBody, TableCell,
  TableHead, TableRow, Chip, Stack, LinearProgress, Alert, Button, Tooltip,
  Snackbar, Dialog, DialogTitle, DialogContent, DialogActions, DialogContentText,
  CardActionArea, IconButton, ToggleButton, ToggleButtonGroup,
} from '@mui/material';
import AutorenewRoundedIcon from '@mui/icons-material/AutorenewRounded';
import LockOpenRoundedIcon from '@mui/icons-material/LockOpenRounded';
import { useCanWrite,
  useSubAudit, useSubBindings, useRotateSub, useConnections, useUnblockIp,
  type AuditEvent, type Binding,
} from '../lib/api';

function when(ts?: number) {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
}

type View = 'all' | 'blocked' | 'high' | 'bindings' | 'blocks';
const PAGE_SIZE = 100;

function StatCard({ label, value, color, active, onClick }: {
  label: string; value: React.ReactNode; color?: string; active: boolean; onClick: () => void;
}) {
  return (
    <Card sx={{ flex: 1, minWidth: 150, borderColor: active ? 'primary.main' : undefined }}>
      <CardActionArea onClick={onClick} aria-pressed={active} aria-controls="audit-results"
        sx={{ height: '100%', textAlign: 'left', bgcolor: active ? 'action.selected' : undefined }}>
        <CardContent>
          <Typography variant="body2" color="text.secondary">{label}</Typography>
          <Typography variant="h4" sx={{ fontWeight: 800, mt: 0.5, color }}>{value}</Typography>
        </CardContent>
      </CardActionArea>
    </Card>
  );
}

function AuditTable({ events }: { events: AuditEvent[] }) {
  return (
    <Table size="small">
      <TableHead>
        <TableRow>
          <TableCell>时间</TableCell>
          <TableCell>用户</TableCell>
          <TableCell>来源 IP</TableCell>
          <TableCell>归属地 / ISP</TableCell>
          <TableCell>客户端</TableCell>
          <TableCell>节点</TableCell>
          <TableCell>订阅格式</TableCell>
          <TableCell>结果</TableCell>
        </TableRow>
      </TableHead>
      <TableBody>
        {events.map((e, i) => (
          <TableRow key={`${e.ts}-${e.ip}-${i}`} hover
            sx={e.blocked && e.status !== 304 ? { bgcolor: 'rgba(244,67,54,.06)' } : undefined}>
            <TableCell sx={{ whiteSpace: 'nowrap' }}>{when(e.ts)}</TableCell>
            <TableCell>{e.user_name ?? e.uuid?.slice(0, 8)}</TableCell>
            <TableCell sx={{ fontFamily: 'monospace' }}>{e.ip}</TableCell>
            {/* e.isp 由后端 sub_audit() 清洗过(砍掉 ASN 机构名里的公司注册地址),
                这里拿到的已经是「中国电信」而不是「…No.31,Jin-rong Street」。 */}
            <TableCell>
              {[e.cc, e.city, e.isp].filter(Boolean).join(' · ') || '—'}
              {['datacenter', 'proxy'].includes(e.net_type ?? '') &&
                <Chip size="small" variant="outlined" sx={{ ml: 0.5 }}
                  label={e.net_label || (e.net_type === 'proxy' ? '代理来源' : '云机房来源')} />}
            </TableCell>
            <TableCell>{[maskClientName(e.app), e.os].filter(Boolean).join(' / ') || maskClientName(e.ua).slice(0, 28)}</TableCell>
            <TableCell>{e.node || '—'}</TableCell>
            <TableCell>
              <Chip size="small" variant="outlined"
                label={e.fmt === 'xray-config' ? 'Xray 完整配置' : 'vless 链接'} />
            </TableCell>
            <TableCell>
              {e.status === 304
                ? <Tooltip title="HTTP 304：订阅未变化，客户端继续使用缓存">
                    <Chip size="small" color="success" label="放行" />
                  </Tooltip>
                : e.blocked
                ? <Chip size="small" color="error" label={`拦截 ${e.status}`} />
                : <Chip size="small" color="success" label="放行" />}
              {(e.violations ?? []).map((v, k) => (
                <Tooltip key={k} title={maskClientName(v.text)}>
                  <Chip size="small" sx={{ ml: 0.5 }}
                    color={v.level === 'high' ? 'error' : 'warning'}
                    label={v.level === 'high' ? '高危' : '中危'} />
                </Tooltip>
              ))}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export default function Audit() {
  const canWrite = useCanWrite();
  const canUnblock = useCanWrite('block');
  const [params, setParams] = useSearchParams();
  const view = params.get('view');
  const tab = view === 'blocks' ? 2 : view === 'bindings' || view === 'high' ? 1 : 0;
  const results = useRef<HTMLDivElement>(null);
  const history = params.get('range') === 'all';
  const audit = useSubAudit(4000);
  function select(next: View, page = 1) {
    setParams({ view: next, ...(history ? { range: 'all' } : {}), ...(page > 1 ? { page: String(page) } : {}) });
    const top = results.current?.getBoundingClientRect().top ?? 0;
    if (top < 72 || top > window.innerHeight - 220) {
      results.current?.scrollIntoView({ block: 'start' });
    }
  }
  const bindings = useSubBindings();
  const conns = useConnections();
  const rotate = useRotateSub();
  const unblock = useUnblockIp();
  const [toast, setToast] = useState('');
  const [confirm, setConfirm] = useState<Binding | null>(null);

  const cutoff = Math.floor(Math.max(audit.dataUpdatedAt, bindings.dataUpdatedAt) / 1000) - 30 * 86400;
  const recent = ({ ts }: { ts: number }) => ts >= cutoff;
  const allEvents = audit.data?.events ?? [];
  const events = history ? allEvents : allEvents.filter(recent);
  const allRows = bindings.data?.bindings ?? [];
  // 接口只返回最新 10 条违规明细。无法完整判断时保留累计风险并明确提示。
  const incomplete = !history && allRows.some(b =>
    b.violation_count > b.violations.length && b.violations.every(recent));
  const rows: Binding[] = history || incomplete ? allRows : allRows.map(b => {
    const violations = b.violations.filter(recent);
    const high = violations.some(v => v.reasons.some(r => r.level === 'high'));
    return { ...b, violations, violation_count: violations.length,
      worst: high ? 'high' : violations.length ? 'medium' : null };
  });
  const blocks = Object.entries(conns.data?.blocks ?? {});
  const highRisk = rows.filter((b) => b.worst === 'high');
  const shownRows = view === 'high' ? highRisk : rows;
  const blocked = events.filter(e => e.blocked && e.status !== 304);
  const filtered = view === 'blocked' ? blocked : events;
  const paged = tab === 0;
  const pageCount = paged ? Math.max(1, Math.ceil(filtered.length / PAGE_SIZE)) : 1;
  const page = Math.min(pageCount, Math.max(1, Math.trunc(Number(params.get('page'))) || 1));
  const shownEvents = paged ? filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE) : filtered;

  return (
    <Box>
      {(audit.isLoading || bindings.isLoading) && <LinearProgress sx={{ mb: 2 }} />}
      {(audit.isError || bindings.isError || conns.isError) && (
        <Alert severity="error" sx={{ mb: 2 }}>
          安全审计数据读取失败：{String(
            (audit.error as Error | null)?.message
            ?? (bindings.error as Error | null)?.message
            ?? (conns.error as Error | null)?.message
            ?? '未知错误')}
        </Alert>
      )}

      <Stack direction="row" sx={{ mb: 2, alignItems: 'center', flexWrap: 'wrap', gap: 2 }}>
        <ToggleButtonGroup exclusive size="small" color="primary" aria-label="审计时间范围"
          value={history ? 'all' : '30d'}
          onChange={(_, value) => {
            if (!value) return;
            const next = new URLSearchParams(params);
            next.delete('page');
            if (value === 'all') next.set('range', 'all');
            else next.delete('range');
            setParams(next);
          }}>
          <ToggleButton value="30d">最近 30 天</ToggleButton>
          <ToggleButton value="all">全部历史</ToggleButton>
        </ToggleButtonGroup>
        <Typography variant="body2" color="text.secondary">
          时间范围仅筛选审计事件和违规记录，绑定画像与生效中的封禁始终完整显示。
        </Typography>
      </Stack>
      {incomplete && <Alert severity="warning" sx={{ mb: 2 }}>
        部分订阅的违规明细不完整，高危订阅和违规次数暂按全部历史显示。
      </Alert>}
      <Stack direction="row" spacing={2} sx={{ mb: 2, flexWrap: 'wrap', gap: 2 }}>
        <StatCard label="审计事件" value={audit.data ? events.length : '—'} active={tab === 0 && view !== 'blocked'} onClick={() => select('all')} />
        <StatCard label="被白名单拦截" value={audit.data ? blocked.length : '—'} color="#ff9800" active={view === 'blocked'} onClick={() => select('blocked')} />
        <StatCard label="高危违规订阅" value={bindings.data ? highRisk.length : '—'} color={highRisk.length ? '#f44336' : undefined} active={view === 'high'} onClick={() => select('high')} />
        <StatCard label="封禁中 IP" value={conns.data ? blocks.length : '—'} active={view === 'blocks'} onClick={() => select('blocks')} />
      </Stack>

      <Alert severity="info" sx={{ mb: 2 }}>
        订阅地址本身就是凭据。部署侧可以拒绝常见浏览器预取，但 User-Agent 可被伪造，
        不能阻止持有链接的人用兼容客户端读取；发现异常后应立即换发，并确认所有副本均已撤销旧地址。
      </Alert>

      <Card id="audit-results" ref={results} sx={{ scrollMarginTop: '80px' }}>
        <CardContent>
          <Tabs value={tab} variant="scrollable" scrollButtons="auto" sx={{ mb: 2 }}>
            <Tab onClick={() => select('all')} label={`订阅拉取审计 (${events.length})`} />
            <Tab onClick={() => select('bindings')} label={`绑定画像与违规 (${rows.length})`} />
            <Tab onClick={() => select('blocks')} label={`IP 黑名单 (${blocks.length})`} />
          </Tabs>

          {(view === 'blocked' || view === 'high') && (
            <Stack direction="row" spacing={1} sx={{ mb: 1, alignItems: 'center' }}>
              <Chip color={view === 'blocked' ? 'warning' : 'error'} variant="outlined"
                label={view === 'blocked' ? `仅显示拦截 · ${filtered.length} 条` : `仅显示高危 · ${shownRows.length} 个订阅`} />
              <Button size="small" onClick={() => select(tab === 0 ? 'all' : 'bindings')}>清除筛选</Button>
            </Stack>
          )}
          {tab === 0 && !audit.isLoading && (shownEvents.length
            ? <>
                <Box sx={{ overflowX: 'auto' }}><AuditTable events={shownEvents} /></Box>
                {pageCount > 1 && (
                  <Stack component="nav" aria-label="审计分页" direction="row" sx={{ mt: 2, gap: 1, alignItems: 'center', justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                    <Typography variant="body2" aria-live="polite">第 {page} / {pageCount} 页 · 共 {filtered.length} 条</Typography>
                    <Button size="small" disabled={page === 1} onClick={() => select(view === 'blocked' ? 'blocked' : 'all', page - 1)}>上一页</Button>
                    <Button size="small" disabled={page === pageCount} onClick={() => select(view === 'blocked' ? 'blocked' : 'all', page + 1)}>下一页</Button>
                  </Stack>
                )}
              </>
            : <Typography sx={{ p: 3 }} color="text.secondary">
                {view === 'blocked' ? '暂无拦截记录' : '暂无审计事件'}
              </Typography>)}

          {tab === 1 && (
            <Box sx={{ overflowX: 'auto' }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>用户</TableCell>
                  <TableCell>归属人</TableCell>
                  <TableCell>基线国家</TableCell>
                  <TableCell>基线客户端</TableCell>
                  <TableCell>违规</TableCell>
                  <TableCell>最近一次违规</TableCell>
                  <TableCell align="right">处置</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {!shownRows.length && !bindings.isLoading && (
                  <TableRow><TableCell colSpan={7}>{view === 'high' ? '暂无高危订阅' : '暂无绑定画像'}</TableCell></TableRow>
                )}
                {shownRows.map((b) => {
                  const last = b.violations[0];
                  return (
                    <TableRow key={b.uuid} hover
                      sx={b.worst === 'high' ? { bgcolor: 'rgba(244,67,54,.06)' } : undefined}>
                      <TableCell>{b.name ?? b.uuid.slice(0, 8)}</TableCell>
                      <TableCell>{b.owner || '—'}</TableCell>
                      <TableCell>{Object.keys(b.countries).join(' / ') || '—'}</TableCell>
                      <TableCell>{Object.keys(b.apps).map(maskClientName).join(' / ') || '—'}</TableCell>
                      <TableCell>
                        {b.violation_count
                          ? <Chip size="small" color={b.worst === 'high' ? 'error' : 'warning'}
                              label={`${b.violation_count} 次`} />
                          : <Chip size="small" variant="outlined" label={history ? '无违规' : '近 30 天无违规'} />}
                      </TableCell>
                      <TableCell>
                        {last
                          ? <>
                              <Typography variant="body2">{when(last.ts)} · {last.ip}</Typography>
                              <Typography variant="caption" color="text.secondary">
                                {last.reasons.map((r) => maskClientName(r.text)).join('；')}
                              </Typography>
                            </>
                          : '—'}
                      </TableCell>
                      <TableCell align="right">
                        <Tooltip title="换发订阅并撤销全部已配置副本的旧地址">
                          <Button size="small" startIcon={<AutorenewRoundedIcon />}
                            color={b.worst === 'high' ? 'error' : 'inherit'}
                            disabled={!canWrite} onClick={() => setConfirm(b)}>换发</Button>
                        </Tooltip>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            </Box>
          )}

          {tab === 2 && (
            <Box sx={{ overflowX: 'auto' }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>IP</TableCell>
                  <TableCell>原因</TableCell>
                  <TableCell>封禁时间</TableCell>
                  <TableCell align="right">操作</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {blocks.map(([ip, info]) => (
                  <TableRow key={ip} hover>
                    <TableCell sx={{ fontFamily: 'monospace' }}>{ip}</TableCell>
                    <TableCell>{maskClientName(info?.reason) || '—'}</TableCell>
                    <TableCell>{when(info?.ts)}</TableCell>
                    <TableCell align="right">
                      <Tooltip title="解除封禁">
                        <IconButton size="small"
                          disabled={!canUnblock} onClick={() => unblock.mutate(ip, { onSuccess: () => setToast(`已解封 ${ip}`) })}>
                          <LockOpenRoundedIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                    </TableCell>
                  </TableRow>
                ))}
                {!blocks.length && (
                  <TableRow><TableCell colSpan={4} sx={{ color: 'text.secondary' }}>暂无封禁</TableCell></TableRow>
                )}
              </TableBody>
            </Table>
            </Box>
          )}
        </CardContent>
      </Card>

      <Dialog open={!!confirm} onClose={() => setConfirm(null)}>
        <DialogTitle>换发订阅 · {confirm?.name}</DialogTitle>
        <DialogContent>
          <DialogContentText>
            将为该账号生成新的订阅地址，并在当前配置的全部订阅副本上撤销旧地址。
            <br /><br />
            <b>影响</b>：任何持有旧链接的人(包括已被转发出去的)立刻取不到内容；
            该用户本人需要重新导入新订阅，否则订阅将停止更新
            (已导入的节点仍可继续使用，不会立即断网)。
          </DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirm(null)}>取消</Button>
          <Button disabled={!canWrite || rotate.isPending} variant="contained" color="error"
            onClick={() => {
              if (!confirm) return;
              rotate.mutate(confirm.uuid, {
                onSuccess: (r) => setToast(r.sync.old_revoked
                  ? `已换发:${r.name ?? r.uuid}，旧地址已从 ${r.sync.targets} 个副本撤销`
                  : `新地址已生效，但 ${r.sync.failed_nodes.length} 个副本仍需人工撤销旧地址`),
                onError: (e) => setToast(`换发失败:${(e as Error).message}`),
              });
              setConfirm(null);
            }}>确认换发</Button>
        </DialogActions>
      </Dialog>

      <Snackbar open={!!toast} autoHideDuration={4000} onClose={() => setToast('')}
        message={toast} anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }} />
    </Box>
  );
}

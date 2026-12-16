// PanAI-FreeVPN — 安全审计
// Copyright (C) 2021 PanAI
//
// 三个分区:
//   订阅拉取审计   谁在什么时间、从哪个 IP、用什么客户端取走了订阅(含被白名单拦截的)
//   绑定画像与违规 每条订阅的基线国家/客户端,以及偏离基线的拉取(高危=疑似外泄)
//   IP 黑名单      当前被封禁的地址
import { useState } from 'react';
import {
  Box, Card, CardContent, Typography, Tabs, Tab, Table, TableBody, TableCell,
  TableHead, TableRow, Chip, Stack, LinearProgress, Alert, Button, Tooltip,
  Snackbar, Dialog, DialogTitle, DialogContent, DialogActions, DialogContentText,
  IconButton,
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

function StatCard({ label, value, color }: { label: string; value: React.ReactNode; color?: string }) {
  return (
    <Card sx={{ flex: 1, minWidth: 150 }}>
      <CardContent>
        <Typography variant="body2" color="text.secondary">{label}</Typography>
        <Typography variant="h4" sx={{ fontWeight: 800, mt: 0.5, color }}>{value}</Typography>
      </CardContent>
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
            <TableCell>{[e.app, e.os].filter(Boolean).join(' / ') || e.ua?.slice(0, 28)}</TableCell>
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
                <Tooltip key={k} title={v.text}>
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
  const [tab, setTab] = useState(0);
  const audit = useSubAudit(300);
  const bindings = useSubBindings();
  const conns = useConnections();
  const rotate = useRotateSub();
  const unblock = useUnblockIp();
  const [toast, setToast] = useState('');
  const [confirm, setConfirm] = useState<Binding | null>(null);

  const events = audit.data?.events ?? [];
  const rows = bindings.data?.bindings ?? [];
  const blocks = Object.entries(conns.data?.blocks ?? {});
  const highRisk = rows.filter((b) => b.worst === 'high').length;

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

      <Stack direction="row" spacing={2} sx={{ mb: 2, flexWrap: 'wrap', gap: 2 }}>
        <StatCard label="审计事件(累计)" value={audit.data?.total ?? 0} />
        <StatCard label="被白名单拦截" value={audit.data?.blocked_total ?? 0} color="#ff9800" />
        <StatCard label="高危违规订阅" value={highRisk} color={highRisk ? '#f44336' : undefined} />
        <StatCard label="封禁中 IP" value={blocks.length} />
      </Stack>

      <Alert severity="info" sx={{ mb: 2 }}>
        订阅地址本身就是凭据。部署侧可以拒绝常见浏览器预取，但 User-Agent 可被伪造，
        不能阻止持有链接的人用兼容客户端读取；发现异常后应立即换发，并确认所有副本均已撤销旧地址。
      </Alert>

      <Card>
        <CardContent>
          <Tabs value={tab} onChange={(_, v) => setTab(v)} sx={{ mb: 2 }}>
            <Tab label={`订阅拉取审计 (${events.length})`} />
            <Tab label={`绑定画像与违规 (${rows.length})`} />
            <Tab label={`IP 黑名单 (${blocks.length})`} />
          </Tabs>

          {tab === 0 && (events.length
            ? <AuditTable events={events} />
            : <Typography sx={{ p: 3 }} color="text.secondary">
                暂无事件。审计按日志偏移增量采集，客户端通常每 12 小时更新一次订阅。
              </Typography>)}

          {tab === 1 && (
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
                {rows.map((b) => {
                  const last = b.violations[0];
                  return (
                    <TableRow key={b.uuid} hover
                      sx={b.worst === 'high' ? { bgcolor: 'rgba(244,67,54,.06)' } : undefined}>
                      <TableCell>{b.name ?? b.uuid.slice(0, 8)}</TableCell>
                      <TableCell>{b.owner || '—'}</TableCell>
                      <TableCell>{Object.keys(b.countries).join(' / ') || '—'}</TableCell>
                      <TableCell>{Object.keys(b.apps).join(' / ') || '—'}</TableCell>
                      <TableCell>
                        {b.violation_count
                          ? <Chip size="small" color={b.worst === 'high' ? 'error' : 'warning'}
                              label={`${b.violation_count} 次`} />
                          : <Chip size="small" variant="outlined" label="正常" />}
                      </TableCell>
                      <TableCell>
                        {last
                          ? <>
                              <Typography variant="body2">{when(last.ts)} · {last.ip}</Typography>
                              <Typography variant="caption" color="text.secondary">
                                {last.reasons.map((r) => r.text).join('；')}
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
          )}

          {tab === 2 && (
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
                    <TableCell>{info?.reason || '—'}</TableCell>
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

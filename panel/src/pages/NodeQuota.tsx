// PanAI-FreeVPN — 每节点配额
// Copyright (C) 2021 PanAI
//
import { useMemo, useState } from 'react';
import {
  Box, Card, CardContent, Typography, Table, TableBody, TableCell, TableHead,
  TableRow, Chip, Stack, LinearProgress, Alert, TextField, InputAdornment, ToggleButton, ToggleButtonGroup,
} from '@mui/material';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import { quotaLabel, useNodeUsage } from '../lib/api';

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

/** 单节点用量条:达到阈值的 80% 转黄，达到阈值转红。 */
function UsageBar({ used, limit }: { used: number; limit: number | null }) {
  if (!limit) {
    return <Typography variant="body2">{used.toFixed(2)} GB<Typography
      component="span" variant="caption" color="text.secondary"></Typography></Typography>;
  }
  const pct = Math.min(100, Math.round((used / limit) * 100));
  const color = pct >= 100 ? 'error' : pct >= 80 ? 'warning' : 'success';
  return (
    <Box sx={{ minWidth: 120 }}>
      <Typography variant="caption">{used.toFixed(2)} / {limit} GB</Typography>
      <LinearProgress variant="determinate" value={pct} color={color}
        sx={{ height: 6, borderRadius: 3, mt: 0.3 }} />
    </Box>
  );
}

export default function NodeQuota() {
  const { data, isLoading, isError } = useNodeUsage();
  const [q, setQ] = useState('');

  const rows = useMemo(() => data?.rows ?? [], [data?.rows]);
  const [scope, setScope] = useState('all');
  const nodes = data?.nodes ?? [];
  const current = data?.current === true;
  const limited = rows.filter(r => r.quota_kind === 'limited' || r.quota_kind === 'account');
  const unlimited = rows.filter(r => r.quota_kind === 'unlimited');
  const unknown = rows.length - limited.length - unlimited.length;
  const selected = scope === 'limited' ? limited : scope === 'unlimited' ? unlimited : rows;
  const filtered = selected.filter(r => r.name.toLowerCase().includes(q.trim().toLowerCase()));
  const ready = !!data?.month && !isError;

  return (
    <Box>
      {isLoading && <LinearProgress sx={{ mb: 2 }} />}
      {isError && <Alert severity="error" sx={{ mb: 2 }}>配额读取失败，请稍后重试。</Alert>}
      <Stack direction="row" sx={{ mb: 2, flexWrap: 'wrap', gap: 2 }}>
        <StatCard label="当前月份" value={data?.month ?? '—'} hint={current ? '本月账本' : '按自然月统计'} />
        <StatCard label="统计账号" value={ready ? rows.length : '—'} hint={unknown ? `待核实 ${unknown} 个` : undefined} />
        <StatCard label="有配额" value={ready ? limited.length : '—'} />
        <StatCard label="不限量" value={ready ? unlimited.length : '—'} />
      </Stack>
      {data && !current && <Alert severity="warning" sx={{ mb: 2 }}>
        本月暂无用量账本。{data.period && `最近账期为 ${data.period}。 `}下表仅展示配置，未采集不代表用量为零。
      </Alert>}
      {ready && <Alert severity="info" sx={{ mb: 2 }}>
        单节点阈值与全节点合计阈值分别计算。达到阈值对应限速。
        {data.automatic_off && ' 面板自动处置已关闭。'}
        不限量账号仍受节点供应商流量保护策略约束。
      </Alert>}
      <Card>
        <CardContent>
          <Stack direction="row" sx={{ mb: 2, alignItems: 'center', flexWrap: 'wrap', gap: 1.5 }}>
            <ToggleButtonGroup size="small" exclusive value={scope} aria-label="配额类型"
              onChange={(_, value) => { if (value) setScope(value); }}>
              <ToggleButton value="all">全部</ToggleButton>
              <ToggleButton value="limited">有配额</ToggleButton>
              <ToggleButton value="unlimited">不限量</ToggleButton>
            </ToggleButtonGroup>
            <TextField type="search" size="small" label="搜索账号" sx={{ flex: '1 1 200px' }}
              value={q} onChange={e => setQ(e.target.value)}
              slotProps={{ input: { startAdornment: (
                <InputAdornment position="start"><SearchRoundedIcon fontSize="small" /></InputAdornment>
              ) } }} />
            <Typography variant="body2" color="text.secondary">共 {filtered.length} 个账号</Typography>
          </Stack>
          <Box sx={{ overflowX: 'auto' }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>账号</TableCell>
                  <TableCell>流量配额</TableCell>
                  {nodes.map(n => <TableCell key={n}>{n}</TableCell>)}
                  <TableCell>已封锁节点</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {filtered.map(r => (
                  <TableRow hover key={r.uuid}>
                    <TableCell sx={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{r.name}</TableCell>
                    <TableCell>
                      <Chip size="small" variant="outlined" label={quotaLabel(r)}
                        color={r.quota_kind === 'unlimited' ? 'success' : r.total_gb ? 'primary' : 'warning'} />
                    </TableCell>
                    {nodes.map(n => (
                      <TableCell key={n}>
                        {current && r.used_gb?.[n] != null
                          ? <UsageBar used={r.used_gb[n]} limit={r.metered_nodes?.includes(n) ? r.limit_gb : null} />
                          : <Typography variant="caption" color="text.secondary">未采集</Typography>}
                      </TableCell>
                    ))}
                    <TableCell>{r.blocked?.length ? r.blocked.join(' / ') : '无'}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
          {!isLoading && !isError && !filtered.length && (
            <Typography sx={{ p: 3, textAlign: 'center' }} color="text.secondary">没有匹配的账号</Typography>
          )}
        </CardContent>
      </Card>
    </Box>
  );
}

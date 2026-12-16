// PanAI-FreeVPN — 每节点配额
// Copyright (C) 2021 PanAI
//
// 职能号在 USA-LAX-A1 / USA-LAX-A2 / NZL-AKL-A1 上各有 10GB 月配额,用满即自动
// 封锁该节点(客户端自然落到未封锁的节点)。
// 这一页要回答的问题是:"这个号为什么少了一个节点" —— 是配额用尽,还是管理员限制。
import { useMemo, useState } from 'react';
import {
  Box, Card, CardContent, Typography, Table, TableBody, TableCell, TableHead,
  TableRow, Chip, Stack, LinearProgress, Alert, TextField, InputAdornment, Tooltip,
} from '@mui/material';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import { useNodeUsage } from '../lib/api';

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

/** 单节点用量条:接近配额转黄,用满转红。 */
function UsageBar({ used, limit }: { used: number; limit: number | null }) {
  if (!limit) {
    return <Typography variant="body2">{used.toFixed(2)} GB<Typography
      component="span" variant="caption" color="text.secondary"> · 不计量</Typography></Typography>;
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
  const { data, isLoading, isError, error } = useNodeUsage();
  const [q, setQ] = useState('');

  const rows = useMemo(() => data?.rows ?? [], [data?.rows]);
  const metered: string[] = useMemo(() => {
    const s = new Set<string>();
    (data?.policies ?? []).forEach((p) => (p.nodes ?? []).forEach((n) => s.add(n)));
    rows.forEach((r) => (r.metered_nodes ?? []).forEach((n) => s.add(n)));
    return [...s].sort();
  }, [data, rows]);

  const filtered = useMemo(() => {
    const k = q.trim().toLowerCase();
    return k ? rows.filter((r) => r.name.toLowerCase().includes(k)) : rows;
  }, [rows, q]);

  const blockedCount = rows.filter((r) => (r.blocked ?? []).length > 0).length;
  const nearLimit = rows.filter((r) => r.limit_gb && (r.metered_nodes ?? []).some(
    (n) => (r.used_gb?.[n] ?? 0) >= r.limit_gb! * 0.8 && (r.used_gb?.[n] ?? 0) < r.limit_gb!)).length;

  return (
    <Box>
      {isLoading && <LinearProgress sx={{ mb: 2 }} />}
      {isError && <Alert severity="error" sx={{ mb: 2 }}>读取失败：{(error as Error).message}</Alert>}

      <Stack direction="row" spacing={2} sx={{ mb: 2, flexWrap: 'wrap', gap: 2 }}>
        <StatCard label="计费期" value={data?.period ?? '—'} hint="跨自然月自动归零并解封" />
        <StatCard label="受配额约束的账号" value={rows.length} />
        <StatCard label="接近配额(≥80%)" value={nearLimit} hint="仍可用,但快到上限" />
        <StatCard label="已封锁节点的账号" value={blockedCount} hint="该节点本期不再可用" />
      </Stack>

      <Alert severity="info" sx={{ mb: 2 }}>
        计量节点：{metered.length ? metered.join(' / ') : '—'}。
        某节点用满配额后会被自动封锁，
        客户端将落到未封锁的节点；跨自然月自动归零解封。
      </Alert>

      <Card>
        <CardContent>
          <TextField
            fullWidth size="small" type="search" label="搜索账号"
            value={q} onChange={(e) => setQ(e.target.value)}
            slotProps={{ input: { startAdornment: (
              <InputAdornment position="start"><SearchRoundedIcon fontSize="small" /></InputAdornment>
            ) } }}
            sx={{ mb: 2 }}
          />
          <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>账号</TableCell>
                {metered.map((n) => <TableCell key={n}>{n}</TableCell>)}
                <TableCell>配额</TableCell>
                <TableCell>已封锁节点</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filtered.map((r) => (
                <TableRow key={r.uuid} hover
                  sx={(r.blocked ?? []).length ? { bgcolor: 'rgba(244,67,54,.06)' } : undefined}>
                  <TableCell sx={{ fontWeight: 600 }}>{r.name}</TableCell>
                  {metered.map((n) => (
                    <TableCell key={n}>
                      <UsageBar used={r.used_gb?.[n] ?? 0}
                        limit={(r.metered_nodes ?? []).includes(n) ? r.limit_gb ?? null : null} />
                    </TableCell>
                  ))}
                  <TableCell>{r.limit_gb ? `${r.limit_gb} GB/节点` : '不限'}</TableCell>
                  <TableCell>
                    {(r.blocked ?? []).length
                      ? (r.blocked ?? []).map((n) => (
                          <Tooltip key={n} title="本期配额已用尽,跨月自动解封">
                            <Chip size="small" color="error" label={n} sx={{ mr: 0.5 }} />
                          </Tooltip>
                        ))
                      : <Chip size="small" variant="outlined" label="无" />}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          </Box>
          {!isLoading && !filtered.length && (
            <Typography sx={{ p: 3, textAlign: 'center' }} color="text.secondary">
              暂无受配额约束的账号用量记录
            </Typography>
          )}
        </CardContent>
      </Card>
    </Box>
  );
}

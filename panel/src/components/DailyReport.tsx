import { useState } from 'react';
import { Alert, Box, Button, Card, CardContent, Stack, Typography, ToggleButton, ToggleButtonGroup,
  LinearProgress, Tooltip, TextField } from '@mui/material';
import { useDailyReport, useReportAccess, type DailyTraffic } from '../lib/api';

function volume(bytes: number) {
  const unit = bytes >= 1e9 ? 1e9 : bytes >= 1e6 ? 1e6 : 1;
  return (bytes / unit).toLocaleString('zh-CN', { maximumFractionDigits: 2 }) +
    (unit === 1e9 ? ' GB' : unit === 1e6 ? ' MB' : ' B');
}

function download(rows: DailyTraffic[]) {
  const csv = ['日期,上行字节,下行字节,合计字节',
    ...rows.map(r => [r.date, r.up, r.down, r.up + r.down].join(','))].join('\r\n');
  const url = URL.createObjectURL(new Blob(['\ufeff', csv], { type: 'text/csv;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = 'traffic-' + rows[0].date + '-' + rows.at(-1)!.date + '.csv';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function DailyReport() {
  const query = useDailyReport();
  const [span, setSpan] = useState('30');
  const all = query.data?.daily ?? [];
  const cutoff = new Date(Date.now() + 8 * 3600000 - (Number(span) - 1) * 86400000);
  const rows = all.filter(r => r.date >= cutoff.toISOString().slice(0, 10));
  const peak = Math.max(1, ...rows.map(r => r.up + r.down));
  const up = rows.reduce((total, r) => total + r.up, 0);
  const down = rows.reduce((total, r) => total + r.down, 0);
  const percent = (amount: number, total: number) =>
    total > 0 ? `（${(100 * amount / total).toFixed(2)}%）` : '';
  return <Card component="section" aria-label="流量趋势">
    <CardContent>
      <Stack direction="row" sx={{ alignItems: 'center', gap: 1, flexWrap: 'wrap', mb: 2 }}>
        <Typography variant="h6" sx={{ mr: 'auto' }}>流量趋势</Typography>
        <ToggleButtonGroup value={span} exclusive size="small" aria-label="流量统计周期"
          onChange={(_, v) => { if (v) setSpan(v); }}>
          {['7', '30', '90'].map(n => <ToggleButton key={n} value={n}>{n} 天</ToggleButton>)}
        </ToggleButtonGroup>
        <Button onClick={() => download(rows)} disabled={!rows.length || query.isError}>导出 CSV</Button>
      </Stack>
      {query.isLoading ? <LinearProgress /> : query.isError ?
        <Alert severity="warning">流量汇总读取失败，请稍后重试。</Alert> : !rows.length ?
        <Typography color="text.secondary">所选时段暂无统计数据</Typography> : <>
        <Stack direction="row" sx={{ gap: 2, flexWrap: 'wrap', mb: 2 }}>
          <Typography>合计 {volume(up + down)}</Typography>
          {([['上行', up, 'primary.main'], ['下行', down, 'success.main']] as const).map(([label, amount, color]) => (
            <Stack key={label} direction="row" sx={{ alignItems: 'center', gap: 1 }}>
              <Box aria-hidden sx={{ width: 12, height: 12, borderRadius: '3px', bgcolor: color }} />
              <Typography>{label} {volume(amount)}{percent(amount, up + down)}</Typography>
            </Stack>
          ))}
        </Stack>
        <Box sx={{ height: 128, display: 'flex', alignItems: 'stretch', gap: '2px', borderBottom: 1, borderColor: 'divider' }}>
          {rows.map(r => (
            <Tooltip key={r.date} title={r.date + ' · 上行 ' + volume(r.up) + percent(r.up, r.up + r.down)
              + ' · 下行 ' + volume(r.down) + percent(r.down, r.up + r.down)}>
              <Box tabIndex={0} sx={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'flex-end',
                '&:hover, &:focus-visible': { bgcolor: 'action.hover' } }}>
                <Box sx={{ height: (100 * r.up / peak) + '%', bgcolor: 'primary.main' }} />
                <Box sx={{ height: (100 * r.down / peak) + '%', bgcolor: 'success.main' }} />
              </Box>
            </Tooltip>
          ))}
        </Box>
        <Stack direction="row" sx={{ justifyContent: 'space-between', mt: 1 }}>
          <Typography variant="caption">{rows[0].date}</Typography>
          <Typography variant="caption">{rows.at(-1)?.date}</Typography>
        </Stack>
        <Typography variant="caption" color="text.secondary">
          每柱代表一天，柱高为当日总量。仅统计有记录的 {rows.length} 天，缺失日期未补零。按来源 IP 汇总，与账号配额及厂商账单的计量范围不同。
        </Typography>
      </>}
    </CardContent>
  </Card>;
}

export function ReaderAccess({ readers }: { readers: { uuid?: string; name: string }[] }) {
  const action = useReportAccess();
  const [name, setName] = useState('');
  const [message, setMessage] = useState('');
  const create = async () => {
    setMessage('');
    try {
      const random = crypto.getRandomValues(new Uint8Array(32));
      const key = 'view_' + btoa(String.fromCharCode(...random)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
      const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key));
      const digest = Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, '0')).join('');
      await navigator.clipboard.writeText(key);
      await action.mutateAsync({ name: name.trim(), digest });
      setName('');
      setMessage('已创建，登录密钥已复制到剪贴板。请安全交付，无法再次查看。');
    } catch {
      setMessage('创建未确认。请先刷新列表核对授权状态，并检查剪贴板权限。');
    }
  };
  return <Card sx={{ mb: 2 }}><CardContent>
    <Typography variant="h6">只读报表授权</Typography>
    <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>仅可查看和导出汇总流量，无法读取账号、订阅、节点或明细记录。</Typography>
    <Stack direction="row" sx={{ gap: 1, flexWrap: 'wrap' }}>
      <TextField size="small" label="报表员名称" value={name} onChange={e => setName(e.target.value)} />
      <Button disabled={action.isPending || !/^[\p{L}\p{N}_.-]{1,48}$/u.test(name.trim())} onClick={create}>创建并复制登录密钥</Button>
    </Stack>
    {readers.map(r => <Stack key={r.uuid} direction="row" sx={{ alignItems: 'center', mt: 1 }}>
      <Typography sx={{ flex: 1 }}>{r.name}</Typography>
      <Button color="error" disabled={!r.uuid || action.isPending} onClick={() => {
        if (confirm('确认撤销此报表员的访问权限？')) action.mutate({ id: r.uuid! }, {
          onSuccess: () => setMessage('已撤销访问权限。'), onError: () => setMessage('撤销未确认，请刷新核对。'),
        });
      }}>撤销授权</Button>
    </Stack>)}
    {message && <Alert severity={message.includes('未确认') ? 'warning' : 'info'}>{message}</Alert>}
  </CardContent></Card>;
}

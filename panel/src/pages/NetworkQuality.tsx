import { BackupRoute } from '../components/BackupRoute';
import { Alert, Box, Button, Card, CardContent, Chip, LinearProgress, Stack, Typography } from '@mui/material';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { useNetworkQuality } from '../lib/api';

const delay = (v: number | null) => v == null ? '—' : v.toLocaleString('zh-CN') + ' ms';

export default function NetworkQuality() {
  const { data, isLoading, isError, refetch, isFetching } = useNetworkQuality();
  if (isLoading) return <LinearProgress />;
  const rows = data?.rows ?? [];
  const outdated = isError || data?.stale;
  const codes = [...new Set(rows.map(r => r.code))];
  const best = rows.find(r => r.code + '-' + r.transport === data?.preferred);
  const name = (kind: string) => kind === 'vision' ? 'Vision / REALITY' : kind === 'h3' ? 'XHTTP / HTTP/3' : 'TCP / REALITY';
  return <Stack spacing={2}>
    <BackupRoute />
    <Stack direction="row" sx={{ justifyContent:'space-between', alignItems:'center', gap:2 }}>
      <Box>
        <Typography variant="h6">{outdated ? '等待有效样本' : '通过检测 ' + rows.filter(r => r.ok).length + ' / ' + rows.length}
          {!outdated && best && ' · 推荐 ' + best.code + ' ' + name(best.transport)}
        </Typography>
        <Typography variant="body2" color="text.secondary">
          管理机每 2 分钟检测一次 · {data?.at ? new Date(data.at * 1000).toLocaleString('zh-CN') : '暂无记录'}
        </Typography>
      </Box>
      <Button disabled={isFetching} onClick={() => refetch()} startIcon={<RefreshRoundedIcon />}>刷新</Button>
    </Stack>
    {outdated && <Alert severity="warning">{rows.length ? '数据已过期，下面是最近一次采集结果。' : '请检查管理机的质量采集服务和管理通道。'}</Alert>}
    {codes.map(code => <Card key={code}><CardContent>
      <Typography variant="h6" sx={{ mb:1 }}>{code}</Typography>
      {rows.filter(r => r.code === code).map(r => <Box key={r.transport} sx={{
        display:'grid', gridTemplateColumns:{xs:'repeat(2,minmax(0,1fr))',md:'1.3fr repeat(4,1fr) 1.4fr'},
        alignItems:'center', gap:2, py:1.5, borderTop:1, borderColor:'divider',
      }}>
        <Typography sx={{ fontWeight:700 }}>{name(r.transport)}</Typography>
        <Box><Chip size="small" variant="outlined" color={outdated ? 'default' : r.ok ? 'success' : 'warning'}
          label={r.ok ? '出口已验证' : '未通过 ' + r.targets + '/2'} /></Box>
        {([['本轮首字节',r.ms],['中位耗时',r.median],['相邻波动',r.jitter]] as const).map(([label,value]) =>
          <Box key={label}><Typography variant="caption" color="text.secondary">{label}</Typography>
            <Typography>{delay(value)}</Typography></Box>)}
        <Box><Typography variant="body2">成功率 {r.success}% · {r.samples} 次</Typography>
          <LinearProgress variant="determinate" value={r.success} color={r.success >= 95 ? 'success' : 'warning'} sx={{ mt:1 }}/></Box>
      </Box>)}
    </CardContent></Card>)}
    <Typography variant="body2" color="text.secondary">每条线路分别访问两个 HTTPS 目标并核对出口。统计最近一小时内最多 30 次检测，推荐结合成功率、首字节耗时和波动。客户端按所在网络独立选路。</Typography>
  </Stack>;
}

import { Grid, Card, CardContent, Box, Typography, LinearProgress, Stack, Avatar, Alert } from '@mui/material';
import PeopleRoundedIcon from '@mui/icons-material/PeopleRounded';
import BoltRoundedIcon from '@mui/icons-material/BoltRounded';
import SouthRoundedIcon from '@mui/icons-material/SouthRounded';
import NorthRoundedIcon from '@mui/icons-material/NorthRounded';
import MemoryRoundedIcon from '@mui/icons-material/MemoryRounded';
import { useServerStatus, useUsers } from '../lib/api';
import { useEncryptionFacts } from '../lib/facts';
import { GOLD_GRADIENT } from '../theme';
import { DailyReport } from '../components/DailyReport';

function fmtBytes(n = 0) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 && i > 0 ? 2 : 0)} ${u[i]}`;
}

function StatCard({ icon, label, value, sub, accent }: {
  icon: React.ReactNode; label: string; value: string; sub?: string; accent?: string;
}) {
  return (
    <Card>
      <CardContent>
        <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
          <Avatar variant="rounded" sx={{ background: accent ?? GOLD_GRADIENT, color: '#1a1205', width: 52, height: 52 }}>
            {icon}
          </Avatar>
          <Box>
            <Typography variant="body2" color="text.secondary">{label}</Typography>
            <Typography variant="h5">{value}</Typography>
            {sub && <Typography variant="caption" color="text.secondary">{sub}</Typography>}
          </Box>
        </Stack>
      </CardContent>
    </Card>
  );
}

export default function Dashboard() {
  const enc = useEncryptionFacts();
  const ss = useServerStatus();
  const users = useUsers();
  const sys = ss.data?.stats?.system ?? {};
  const ramPct = sys.ram_total ? Math.round(((sys.ram_used ?? 0) / sys.ram_total) * 100) : 0;
  const statisticalUsers = (users.data ?? []).filter((u) => !u.exclude_from_panel_statistics);
  const onlineUsers = statisticalUsers.filter((u) => u.is_active).length;
  const metricsReady = !ss.isError && !!ss.data?.stats?.system;
  const usersReady = !users.isError && !!users.data;
  const metric = (value: number | undefined, format: (n: number) => string) =>
    metricsReady && typeof value === 'number' && Number.isFinite(value) ? format(value) : '—';
  const ramReady = metricsReady && typeof sys.ram_used === 'number' && typeof sys.ram_total === 'number' && sys.ram_total > 0;
  const cpuReady = metricsReady && typeof sys.cpu_percent === 'number';

  return (
    <Box>
      {(ss.isError || users.isError) && <Alert severity="error" sx={{ mb: 2.5 }}>
        数据读取失败。未知指标显示为“—”，请稍后重试。
      </Alert>}
      <Grid container spacing={2.5}>
        <Grid size={{ xs: 12, sm: 6, lg: 3 }}>
          <StatCard icon={<PeopleRoundedIcon />} label="用户总数" value={usersReady ? String(statisticalUsers.length) : '—'}
            sub={usersReady ? `${onlineUsers} 个活跃` : '等待用户数据'} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, lg: 3 }}>
          <StatCard icon={<SouthRoundedIcon />} label="实时下行" value={metric(sys.bytes_recv, n => `${fmtBytes(n)}/s`)}
            sub={metricsReady && sys.bytes_recv_cumulative != null ? `内核启动后累计 ${metric(sys.bytes_recv_cumulative, fmtBytes)}` : '等待节点采样'} accent="linear-gradient(135deg,#3ddc97,#2bb673)" />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, lg: 3 }}>
          <StatCard icon={<NorthRoundedIcon />} label="实时上行" value={metric(sys.bytes_sent, n => `${fmtBytes(n)}/s`)}
            sub={metricsReady && sys.bytes_sent_cumulative != null ? `内核启动后累计 ${metric(sys.bytes_sent_cumulative, fmtBytes)}` : '等待节点采样'} accent="linear-gradient(135deg,#7c9cff,#5a78e0)" />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, lg: 3 }}>
          <StatCard icon={<BoltRoundedIcon />} label="在线连接 / 独立 IP"
            value={`${metric(sys.total_connections, String)} / ${metric(sys.total_unique_ips, String)}`} sub={sys.total_connections == null ? '等待在线数据' : '按账号与 IP 配对 · 缓存 90 秒'}
            accent="linear-gradient(135deg,#ffb347,#ff7c5c)" />
        </Grid>

        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ height: '100%' }}>
            <CardContent>
              <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', mb: 2 }}>
                <MemoryRoundedIcon color="primary" />
                <Typography variant="h6">主面板资源</Typography>
              </Stack>
              <Typography variant="body2" color="text.secondary">{ramReady ? `内存 ${fmtBytes(sys.ram_used)} / ${fmtBytes(sys.ram_total)} (${ramPct}%)` : '内存 —'}</Typography>
              {ramReady && <LinearProgress variant="determinate" value={ramPct} sx={{ my: 1, height: 10, borderRadius: 6 }} />}
              <Typography variant="body2" color="text.secondary">{cpuReady ? `CPU ${Math.round(sys.cpu_percent!)}%` : 'CPU —'}</Typography>
              {cpuReady && <LinearProgress variant="determinate" value={Math.round(sys.cpu_percent!)} color="warning" sx={{ mt: 1, height: 10, borderRadius: 6 }} />}
            </CardContent>
          </Card>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ height: '100%' }}>
            <CardContent>
              <Typography variant="h6" sx={{ mb: 1 }}>加密 / 协议</Typography>
              <Stack spacing={1}>
                <Row k="核心" v={enc.core} />
                <Row k="传输安全" v={enc.transport} />
                <Row k="数据加密" v={enc.crypto} hot={enc.pq} />
                <Row k="端口" v={enc.port} />
                <Row k="节点" v={enc.nodes} />
              </Stack>
            </CardContent>
          </Card>
        </Grid>
        <Grid size={12}><DailyReport /></Grid>
      </Grid>
    </Box>
  );
}

function Row({ k, v, hot }: { k: string; v: string; hot?: boolean }) {
  return (
    <Stack direction="row" sx={{ justifyContent: 'space-between', py: 0.75, borderBottom: '1px solid rgba(255,255,255,.06)' }}>
      <Typography variant="body2" color="text.secondary">{k}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 600, color: hot ? 'primary.main' : 'text.primary' }}>{v}</Typography>
    </Stack>
  );
}

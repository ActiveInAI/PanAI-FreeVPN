import { useState } from 'react';
import {
  Box, Card, CardContent, Typography, Stack, Chip, Grid, Avatar, Button, Alert,
  TextField, FormControlLabel, Checkbox, Divider, CircularProgress, Link,
} from '@mui/material';
import RouterRoundedIcon from '@mui/icons-material/RouterRounded';
import ShieldRoundedIcon from '@mui/icons-material/ShieldRounded';
import ShoppingCartRoundedIcon from '@mui/icons-material/ShoppingCartRounded';
import RocketLaunchRoundedIcon from '@mui/icons-material/RocketLaunchRounded';
import { useAdmins, useStartDeploy, useDeployStatus, useNodeTraffic } from '../lib/api';
import { GOLD_GRADIENT } from '../theme';

// 搬瓦工返佣链接：买机器走此链接（free-VPN 靠 VPS 返佣变现）
const BANDWAGON_AFFILIATE_URL = 'https://bandwagonhost.com/aff.php?aff=81547';
const NODE_CODE_RE = /^[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+$/;

export function Admins() {
  const { data } = useAdmins();
  return (
    <Box>
      <Typography variant="h5" sx={{ mb: 2 }}>管理员</Typography>
      <Grid container spacing={2}>
        {(data ?? []).map((a, i) => (
          <Grid size={{ xs: 12, sm: 6, md: 4 }} key={a.uuid ?? i}>
            <Card><CardContent>
              <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                <Avatar sx={{ background: GOLD_GRADIENT, color: '#1a1205', fontWeight: 800 }}>
                  {a.name?.slice(0, 1).toUpperCase()}
                </Avatar>
                <Box>
                  <Typography sx={{ fontWeight: 700 }}>{a.name}</Typography>
                  <Chip size="small" label={a.mode ?? 'admin'} sx={{ mt: 0.5 }} />
                </Box>
              </Stack>
              <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1.5 }}>
                上限 {a.max_users ?? '∞'} 用户 · {a.max_active_users ?? '∞'} 活跃 · 语言 {a.lang}
              </Typography>
            </CardContent></Card>
          </Grid>
        ))}
      </Grid>
    </Box>
  );
}

const NODES = [
  { name: '美国LAX-A1', ip: '93.179.112.188', flag: '🇺🇸' },
  { name: '荷兰AMS-A1', ip: '185.239.69.219', flag: '🇳🇱' },
  { name: '美国LAX-A2', ip: '104.194.83.102', flag: '🇺🇸' },
];

function AutoDeployCard() {
  const start = useStartDeploy();
  const [jobId, setJobId] = useState<string | null>(null);
  const status = useDeployStatus(jobId);
  const [f, setF] = useState({
    node_code: '', label: '', country: '', sni: 'www.microsoft.com', port: '443',
    veid: '', api_key: '',
  });
  const [confirmed, setConfirmed] = useState(false);
  const [register, setRegister] = useState(true);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setF({ ...f, [k]: e.target.value });

  const phase = status.data?.status; // queued | running | done | undefined
  const busy = start.isPending || (!!jobId && phase !== 'done');
  const codeOk = NODE_CODE_RE.test(f.node_code.toUpperCase());
  const canSubmit = confirmed && codeOk && f.veid.trim() && f.api_key.trim() && !busy;

  const onSubmit = () => {
    start.mutate(
      {
        node_code: f.node_code.toUpperCase(),
        label: f.label,
        country: f.country,
        sni: f.sni || 'www.microsoft.com',
        port: Number(f.port) || 443,
        veid: f.veid.trim(),
        api_key: f.api_key.trim(),
        register,
      },
      { onSuccess: (job) => setJobId(job.job_id) },
    );
  };

  return (
    <Card sx={{ mb: 2 }}>
      <CardContent>
        <Typography variant="h6" sx={{ mb: 0.5 }}>自动部署新节点（搬瓦工 API）</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
          KiwiVM 不支持 API 开机，只接管「重装 → 部署」。买机器请走返佣链接，回填 VEID / API key 后一键部署。
        </Typography>

        <Button
          variant="outlined" startIcon={<ShoppingCartRoundedIcon />}
          href={BANDWAGON_AFFILIATE_URL} target="_blank" rel="noopener" sx={{ mb: 2 }}
        >
          ① 购买搬瓦工 VPS（返佣链接）
        </Button>

        <Grid container spacing={1.5}>
          <Grid size={{ xs: 12, sm: 4 }}>
            <TextField fullWidth size="small" label="② 节点代码" placeholder="USA-LAX-A1"
              value={f.node_code} onChange={set('node_code')}
              error={!!f.node_code && !codeOk}
              helperText={!!f.node_code && !codeOk ? '格式：USA-LAX-A1' : ' '} />
          </Grid>
          <Grid size={{ xs: 12, sm: 4 }}>
            <TextField fullWidth size="small" label="国家城市" placeholder="美国 洛杉矶"
              value={f.label} onChange={set('label')} helperText=" " />
          </Grid>
          <Grid size={{ xs: 12, sm: 4 }}>
            <TextField fullWidth size="small" label="国家码(ISO-2)" placeholder="US"
              value={f.country} onChange={set('country')} helperText=" " />
          </Grid>
          <Grid size={{ xs: 6, sm: 4 }}>
            <TextField fullWidth size="small" label="Reality 伪装域名"
              value={f.sni} onChange={set('sni')} helperText=" " />
          </Grid>
          <Grid size={{ xs: 6, sm: 2 }}>
            <TextField fullWidth size="small" label="端口" value={f.port} onChange={set('port')} helperText=" " />
          </Grid>
          <Grid size={{ xs: 6, sm: 3 }}>
            <TextField fullWidth size="small" label="③ KiwiVM VEID"
              value={f.veid} onChange={set('veid')} helperText=" " />
          </Grid>
          <Grid size={{ xs: 6, sm: 3 }}>
            <TextField fullWidth size="small" type="password" label="③ KiwiVM API key"
              value={f.api_key} onChange={set('api_key')} helperText=" " />
          </Grid>
        </Grid>

        <Alert severity="error" sx={{ mt: 1, mb: 1 }}>
          <b>部署会重装该 VPS 系统，目标机器上的全部数据将被抹除！</b>请勿对承载生产流量的现有节点执行。
        </Alert>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} sx={{ alignItems: { sm: 'center' } }}>
          <FormControlLabel
            control={<Checkbox checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />}
            label="我确认该机器可被重装、其上数据可丢弃" />
          <FormControlLabel
            control={<Checkbox checked={register} onChange={(e) => setRegister(e.target.checked)} />}
            label="部署成功后接入并登记节点" />
          <Box sx={{ flexGrow: 1 }} />
          <Button
            variant="contained" startIcon={busy ? <CircularProgress size={16} /> : <RocketLaunchRoundedIcon />}
            disabled={!canSubmit} onClick={onSubmit}
          >
            {busy
              ? (phase === 'running' ? '部署中…（重装+部署，数分钟）' : start.isPending ? '提交中…' : '排队中…')
              : '开始部署'}
          </Button>
        </Stack>

        {start.isError && (
          <Alert severity="error" sx={{ mt: 1.5 }}>
            提交失败：{(start.error as Error)?.message ?? '未知错误'}
            <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
              若是 404，说明后端 <code>/deploy/kiwivm</code> 端点尚未在 9009 后端实现。
            </Typography>
          </Alert>
        )}
        {!!jobId && phase !== 'done' && (
          <Alert severity="info" sx={{ mt: 1.5 }}>
            任务 <code>{jobId.slice(0, 8)}</code> {phase === 'running' ? '执行中（重装+部署，数分钟，可离开页面）' : '已入队…'}
          </Alert>
        )}
        {phase === 'done' && (
          <Alert severity={status.data?.ok ? 'success' : 'warning'} sx={{ mt: 1.5 }}>
            {status.data?.ok ? '部署完成。' : `部署未成功：${status.data?.error ?? ''}`}
            {status.data?.vless && (
              <Typography variant="caption" sx={{ display: 'block', mt: 0.5, wordBreak: 'break-all' }}>
                vless:// 已生成并登记（勿外泄）。
              </Typography>
            )}
          </Alert>
        )}
        <Divider sx={{ mt: 2 }} />
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
          <Link href={BANDWAGON_AFFILIATE_URL} target="_blank" rel="noopener">返佣链接</Link>
          {' '}aff=81547。凭据仅用于本次部署请求；重装生成的 root 密码为瞬时值，不落库。
        </Typography>
      </CardContent>
    </Card>
  );
}

export function Nodes() {
  const traffic = useNodeTraffic();
  const tmap = new Map((traffic.data?.nodes ?? []).map((t) => [t.address, t]));
  return (
    <Box>
      <Typography variant="h5" sx={{ mb: 1 }}>节点 / 加密</Typography>
      <Alert severity="success" icon={<ShieldRoundedIcon />} sx={{ mb: 2 }}>
        全部节点已启用 <b>ML-KEM-768 后量子加密</b> + REALITY(伪装 www.apple.com) + Xray-core，端口 443。
      </Alert>
      <AutoDeployCard />
      <Grid container spacing={2}>
        {NODES.map((n) => {
          const t = tmap.get(n.ip);
          const rem = t?.remaining_gb;
          const low = !!t?.low;
          return (
          <Grid size={{ xs: 12, sm: 6, md: 4 }} key={n.ip}>
            <Card sx={low ? { border: '1px solid', borderColor: 'warning.main' } : undefined}><CardContent>
              <Stack direction="row" spacing={2} sx={{ alignItems: 'center', mb: 1 }}>
                <Avatar variant="rounded" sx={{ background: GOLD_GRADIENT, color: '#1a1205' }}>
                  <RouterRoundedIcon />
                </Avatar>
                <Box>
                  <Typography sx={{ fontWeight: 700 }}>{n.flag} {n.name}</Typography>
                  <Typography variant="caption" color="text.secondary">{n.ip}:443</Typography>
                </Box>
              </Stack>
              <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
                <Chip size="small" color="success" variant="outlined" label="● 在线" />
                <Chip size="small" color="primary" variant="outlined" label="后量子" />
                <Chip size="small" variant="outlined" label="REALITY" />
                {rem != null && (
                  <Chip size="small" color={low ? 'warning' : 'default'}
                    variant={low ? 'filled' : 'outlined'}
                    label={`剩余 ${rem}GB${t?.quota_gb ? ` / ${t.quota_gb}GB` : ''}`} />
                )}
                {rem == null && <Chip size="small" variant="outlined" label="流量未接(需 KiwiVM 凭据)" />}
              </Stack>
            </CardContent></Card>
          </Grid>
        );})}
      </Grid>
    </Box>
  );
}

function KV({ k, v, hot }: { k: string; v: string; hot?: boolean }) {
  return (
    <Stack direction="row" sx={{ justifyContent: 'space-between', py: 0.75, borderBottom: '1px solid rgba(255,255,255,.06)' }}>
      <Typography variant="body2" color="text.secondary">{k}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 600, color: hot ? 'primary.main' : 'text.primary', wordBreak: 'break-all', textAlign: 'right' }}>{v}</Typography>
    </Stack>
  );
}

export function Settings() {
  return (
    <Box>
      <Typography variant="h5" sx={{ mb: 2 }}>设置</Typography>
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card><CardContent>
            <Typography variant="h6" sx={{ mb: 1 }}>品牌 / 部署</Typography>
            <Stack spacing={0.5}>
              <KV k="产品" v="Arch-GPT-VPN" />
              <KV k="管理引擎" v="自研后端 · 直管 Xray" hot />
              <KV k="代理核心" v="Xray-core (latest)" />
              <KV k="数据加密" v="ML-KEM-768 后量子" hot />
              <KV k="传输安全" v="REALITY · www.apple.com" />
              <KV k="端口" v="443" />
            </Stack>
          </CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card><CardContent>
            <Typography variant="h6" sx={{ mb: 1 }}>订阅 / 接入</Typography>
            <Stack spacing={0.5}>
              <KV k="订阅域名" v="sub.ko.tw.cn" />
              <KV k="推荐客户端" v="V2RayTUN（支持后量子）" />
              <KV k="节点" v="美国LAX-A1 / 荷兰AMS-A1 / 美国LAX-A2" />
            </Stack>
            <Alert severity="info" sx={{ mt: 2 }}>
              在「用户管理」新增成员后,点该用户的<b>复制订阅链接</b>发给对方,用 V2RayTUN 导入即可。
            </Alert>
          </CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12 }}>
          <Card><CardContent>
            <Typography variant="h6" sx={{ mb: 1 }}>规划中</Typography>
            <Typography variant="body2" color="text.secondary">
              品牌定制、自定义订阅模板、黑白名单 / IP 策略、审计日志、流量统计(接 Xray Stats API)将逐步上线。
            </Typography>
          </CardContent></Card>
        </Grid>
      </Grid>
    </Box>
  );
}

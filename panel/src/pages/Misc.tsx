import PasskeySettings from '../components/PasskeySettings';
import { useState } from 'react';
import {
  Box, Card, CardContent, Typography, Stack, Chip, Grid, Avatar, Button, Alert,
  TextField, FormControlLabel, Checkbox, Divider, CircularProgress,
  ToggleButton, ToggleButtonGroup, MenuItem, Dialog, DialogActions, DialogContent, DialogTitle, LinearProgress,
} from '@mui/material';
import ArrowForwardRoundedIcon from '@mui/icons-material/ArrowForwardRounded';
import OpenInNewRoundedIcon from '@mui/icons-material/OpenInNewRounded';
import SecurityRoundedIcon from '@mui/icons-material/SecurityRounded';
import NotificationsRoundedIcon from '@mui/icons-material/NotificationsRounded';
import MemoryRoundedIcon from '@mui/icons-material/MemoryRounded';
import QrCode2RoundedIcon from '@mui/icons-material/QrCode2Rounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { Link as RouterLink } from 'react-router-dom';
import ShoppingCartRoundedIcon from '@mui/icons-material/ShoppingCartRounded';
import RocketLaunchRoundedIcon from '@mui/icons-material/RocketLaunchRounded';
import { useKernel, useCanWrite, useAdmins, useStartDeploy, useDeployStatus, useNodeTraffic,
  useAlertConfig, useMe, useSetWatch } from '../lib/api';
import { inboundFacts, needsProviderCheck, useEncryptionFacts } from '../lib/facts';
import { GOLD_GRADIENT } from '../theme';

import { ProviderOffers, ProviderPurchase } from '../components/ProviderOffers';
import { ReaderAccess } from '../components/DailyReport';

const NODE_CODE_RE = /^[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+$/;

export function Admins() {
  const { data, isLoading, isError } = useAdmins();
  const me = useMe();
  if (isLoading) return <LinearProgress />;
  if (isError) return <Alert severity="error">无法读取管理员列表</Alert>;
  if (!data?.length) return <Alert severity="info">暂无管理员记录</Alert>;
  return (
    <Box>
      {me.data?.manage_readers ? <ReaderAccess readers={data.filter(a => a.mode === 'report_reader')} /> :
        <Alert severity="info" sx={{ mb: 2 }}>
          {me.data?.manual_only ? '受控管理仅允许手动启停账号及管理来源封禁。' : '当前权限仅可查看管理员列表。'}
          报表员仅可查看汇总流量。系统管理员由服务端配置。
        </Alert>}
      <Grid container spacing={2}>
        {data.map((a, i) => (
          <Grid size={{ xs: 12, sm: 6, md: 4 }} key={a.uuid ?? i}>
            <Card><CardContent>
              <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                <Avatar sx={{ background: GOLD_GRADIENT, color: '#1a1205', fontWeight: 800 }}>
                  {a.name?.slice(0, 1).toUpperCase()}
                </Avatar>
                <Box>
                  <Typography sx={{ fontWeight: 700 }}>{a.name}</Typography>
                  <Chip size="small" label={a.mode === 'super_admin' ? '超级管理员' : a.mode === 'admin' ? '管理员'
                    : a.mode === 'report_reader' ? '只读报表员' : '只读'} sx={{ mt: 0.5 }} />
                </Box>
              </Stack>
              <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1.5 }}>
                {a.mode === 'report_reader' ? '汇总流量 · CSV 导出' : '权限来源 · 服务端配置'}
              </Typography>
            </CardContent></Card>
          </Grid>
        ))}
      </Grid>
    </Box>
  );
}

// 节点一律由 /nodes/traffic/ 实时下发,不再在前端写死 —— 曾因写死而漏掉
// 2026-08-03 新增的 NZL-AKL-A1(面板上看不见,等于运维盲区)。
const FLAG: Record<string, string> = {
  USA: '🇺🇸', NLD: '🇳🇱', NZL: '🇳🇿', SGP: '🇸🇬', JPN: '🇯🇵',
  HKG: '🇭🇰', GBR: '🇬🇧', DEU: '🇩🇪', KOR: '🇰🇷', TWN: '🇹🇼',
};
const flagOf = (code?: string) => FLAG[(code ?? '').slice(0, 3)] ?? '🌐';
const PROVIDER_LABEL: Record<string, string> = {
  kiwivm: '搬瓦工 · 有厂商 API',
  kuroit: 'Kuroit',
};
const PROVIDER_LINKS = {
  kiwivm: {
    console: 'https://kiwivm.64clouds.com/', label: 'KiwiVM 控制台',
    account: 'https://bandwagonhost.com/clientarea.php', status: 'https://bwhstatus.com/',
  },
  kuroit: {
    console: 'https://console.webpillar.co.uk/', label: 'Kuroit 控制台',
    account: 'https://my.kuroit.com/clientarea.php', status: 'https://status.kuroit.com/',
  },
};

function ProviderLinks({ provider }: { provider: keyof typeof PROVIDER_LINKS }) {
  const links = PROVIDER_LINKS[provider];
  return (
    <Stack direction="row" sx={{ mt: 1, gap: 1, flexWrap: 'wrap' }}>
      <Button href={links.console} target="_blank" rel="noopener noreferrer"
        size="small" variant="outlined" endIcon={<OpenInNewRoundedIcon />}>{links.label}</Button>
      <Button href={links.account} target="_blank" rel="noopener noreferrer" size="small">客户中心</Button>
      <Button href={links.status} target="_blank" rel="noopener noreferrer" size="small">服务状态</Button>
      <ProviderPurchase provider={provider} compact />
    </Stack>
  );
}

const KUROIT_STATUS: Record<string, string> = {
  verified: '已核对实例与用量',
  not_configured: '未配置客户接口',
  configuration_error: '请核对接口配置及文件权限',
  access_denied: '认证失败或权限不足',
  instance_denied: '该令牌无法读取目标实例',
  service_unavailable: '令牌已停用或服务维护中',
  rate_limited: '厂商限制请求频率',
  invalid_response: '实例或数据校验失败',
  unavailable: '厂商接口暂不可用',
};

const SOURCE_LABEL: Record<string, string> = {
  kuroit: '用量来自 Kuroit API',
  kiwivm: '用量来自厂商 API',
  vnstat: '用量来自节点自计量(vnstat)',
  none: '用量未接',
};

function AutoDeployCard({ jobId, setJobId }: { jobId: string | null; setJobId: (id: string) => void }) {
  const canWrite = useCanWrite();
  const start = useStartDeploy();
  const status = useDeployStatus(jobId);
  const [f, setF] = useState({
    node_code: '', label: '', country: '', sni: 'www.apple.com', port: '443',
    veid: '', api_key: '', provider: 'kiwivm', ip: '', ssh_port: '22', root_password: '',
  });
  const [confirmed, setConfirmed] = useState(false);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => {
    setConfirmed(false);
    setF({ ...f, ...(k === 'provider' ? { api_key: '', root_password: '', veid: '', ip: '' } : {}), [k]: e.target.value });
  };

  const phase = status.data?.status; // queued | running | done | undefined
  const busy = start.isPending || (!!jobId && phase !== 'done');
  const codeOk = NODE_CODE_RE.test(f.node_code.toUpperCase());
  // 当前 Kuroit 驱动由操作者在网页控制台完成重装，面板接管 SSH 部署，
  // 所以它要的是 IP 与重装后的 root 密码,而不是 VEID / API key。
  const isKuroit = f.provider === 'kuroit';
  const credsOk = isKuroit
    ? !!f.ip.trim() && !!f.root_password.trim()
    : !!f.veid.trim() && !!f.api_key.trim();
  const canSubmit = canWrite && confirmed && codeOk && credsOk && !busy;

  const onSubmit = () => {
    if (!canSubmit) return;
    start.mutate(
      {
        node_code: f.node_code.toUpperCase(),
        label: f.label,
        country: f.country,
        sni: f.sni || 'www.apple.com',
        port: Number(f.port) || 443,
        provider: f.provider as 'kiwivm' | 'kuroit',
        veid: f.veid.trim(),
        api_key: f.api_key.trim(),
        ip: f.ip.trim(),
        ssh_port: Number(f.ssh_port) || 22,
        root_password: f.root_password,
        register: false,
      },
      { onSuccess: (job) => { setJobId(job.job_id); setConfirmed(false); setF(prev => ({ ...prev, api_key: '', root_password: '' })); } },
    );
  };

  return (
    <Box sx={{ pt: 1 }}>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
          {isKuroit
            ? '请先在 Kuroit 控制台重装 Debian 12，再使用 SSH 部署。'
            : '请填写待重装的 KiwiVM 实例信息。确认目标机器后再提交。'}
        </Typography>

        <Stack direction="row" spacing={1} sx={{ mb: 2, flexWrap: 'wrap', alignItems: 'center' }}>
          <TextField select size="small" label="供应商" sx={{ minWidth: 210 }}
            value={f.provider} onChange={set('provider')}>
            <MenuItem value="kiwivm">搬瓦工 KiwiVM · 有厂商 API</MenuItem>
            <MenuItem value="kuroit">Kuroit · 已有主机 SSH 部署</MenuItem>
          </TextField>
          <ProviderPurchase provider={isKuroit ? 'kuroit' : 'kiwivm'} />
        </Stack>

        <Grid container spacing={1.5}>
          <Grid size={{ xs: 12, sm: 4 }}>
            <TextField fullWidth size="small" label="节点代码" placeholder="USA-LAX-A1"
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
          {isKuroit ? (
            <>
              <Grid size={{ xs: 6, sm: 4 }}>
                <TextField fullWidth size="small" label="服务器 IP" placeholder="203.0.113.10"
                  value={f.ip} onChange={set('ip')} helperText=" " />
              </Grid>
              <Grid size={{ xs: 6, sm: 2 }}>
                <TextField fullWidth size="small" label="SSH 端口"
                  value={f.ssh_port} onChange={set('ssh_port')} helperText=" " />
              </Grid>
              <Grid size={{ xs: 12, sm: 6 }}>
                <TextField fullWidth size="small" type="password" autoComplete="new-password" label="重装后 root 密码"
                  value={f.root_password} onChange={set('root_password')} helperText=" " />
              </Grid>
            </>
          ) : (
            <>
              <Grid size={{ xs: 6, sm: 3 }}>
                <TextField fullWidth size="small" label="KiwiVM VEID"
                  value={f.veid} onChange={set('veid')} helperText=" " />
              </Grid>
              <Grid size={{ xs: 6, sm: 3 }}>
                <TextField fullWidth size="small" type="password" autoComplete="new-password" label="KiwiVM API key"
                  value={f.api_key} onChange={set('api_key')} helperText=" " />
              </Grid>
            </>
          )}
        </Grid>

        <Alert severity={isKuroit ? 'warning' : 'error'} sx={{ mt: 1, mb: 1 }}>
          {isKuroit ? (
            <><b>面板不会替你重装 Kuroit 机器</b>，重装请在其网页控制台自行完成。
              这里只会 SSH 进去安装并覆盖 Xray 配置 —— 请勿对承载生产流量的现有节点执行。</>
          ) : (
            <><b>部署会重装该 VPS 系统，目标机器上的全部数据将被抹除！</b>请勿对承载生产流量的现有节点执行。</>
          )}
        </Alert>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} sx={{ alignItems: { sm: 'center' } }}>
          <FormControlLabel
            control={<Checkbox checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />}
            label="我确认该机器可被重装、其上数据可丢弃" />
          <Typography variant="body2" color="text.secondary">请先独立核验 SSH 主机密钥。新节点部署后需另行验收登记。</Typography>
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
          </Alert>
        )}
        <Divider sx={{ mt: 2 }} />
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
          仅在确认目标机器后填写部署凭据。关闭窗口会清空输入内容。
        </Typography>
    </Box>
  );
}

export function Nodes() {
  const traffic = useNodeTraffic();
  const kernel = useKernel();
  const canDeploy = useCanWrite();
  const [offers, setOffers] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [deploy, setDeploy] = useState(false);
  const [addresses, setAddresses] = useState(false);
  const [attention, setAttention] = useState(false);
  const busy = traffic.isFetching || kernel.isFetching;
  const nodes = (traffic.data?.nodes ?? []).map(t => {
    const matches = kernel.data?.nodes?.filter(k => k.code === t.code) ?? [];
    const k = !kernel.isError && matches.length === 1 && matches[0].ok !== false ? matches[0] : undefined;
    const facts = inboundFacts(k);
    const { ports } = facts;
    const running = k?.active === 'active';
    const pct = t.quota_gb && t.quota_gb > 0 && t.used_gb != null
      ? Math.max(0, t.used_gb / t.quota_gb * 100) : null;
    const issue = !!t.low || !!t.error || pct == null || t.remaining_gb == null ||
      needsProviderCheck(t) || !facts.encrypted || !facts.complete || !running;
    return { t, k, ports, running, pct, issue, facts };
  });
  const alerts = nodes.filter(n => n.issue);
  const shown = attention ? alerts : nodes;
  const loaded = !!traffic.data && !traffic.isError;
  const summary = [
    ['已配置节点', loaded ? nodes.length : '—'],
    ['内核运行中', loaded && !kernel.isLoading && !kernel.isError ? nodes.filter(n => n.running).length : '—'],
    ['流量预警', loaded ? nodes.filter(n => n.t.low).length : '—'],
    ['待检查', loaded && !kernel.isLoading ? alerts.length : '—'],
  ] as const;

  return (
    <Box>
      <Stack direction="row" sx={{ mb: 2, gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
        <Box sx={{ flex: '1 1 210px' }}>
          <Typography variant="h6">节点概览</Typography>
          <Typography variant="body2" color="text.secondary">
            {traffic.dataUpdatedAt ? '流量读取于 ' + new Date(traffic.dataUpdatedAt).toLocaleTimeString('zh-CN') : '等待读取流量'}
            {' · '}每 5 分钟刷新
          </Typography>
        </Box>
        <Button variant="outlined" disabled={busy} startIcon={<RefreshRoundedIcon />}
          onClick={() => { void traffic.refetch(); void kernel.refetch(); }}>{busy ? '刷新中' : '刷新'}</Button>
        <Button variant="outlined" startIcon={<ShoppingCartRoundedIcon />} onClick={() => setOffers(true)}>
          优惠购买
        </Button>
        <Button variant="contained" disabled={!canDeploy} startIcon={<RocketLaunchRoundedIcon />}
          sx={{ display: !canDeploy ? { xs: 'none', sm: 'inline-flex' } : 'inline-flex' }}
          onClick={() => setDeploy(true)}>{jobId ? '查看部署任务' : '部署新节点'}</Button>
      </Stack>
      {!canDeploy && <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        当前管理权限不含节点部署。
      </Typography>}
      {offers && <ProviderOffers onClose={() => setOffers(false)} />}
      {deploy && canDeploy && <Dialog open fullWidth maxWidth="md" aria-labelledby="deploy-title" onClose={() => setDeploy(false)}>
        <DialogTitle id="deploy-title">部署新节点</DialogTitle>
        <DialogContent><AutoDeployCard jobId={jobId} setJobId={setJobId} /></DialogContent>
        <DialogActions><Button onClick={() => setDeploy(false)}>关闭</Button></DialogActions>
      </Dialog>}
      {traffic.isError && <Alert severity="error" sx={{ mb: 2 }}>节点流量读取失败。已有数据可能过期，请重试。</Alert>}
      {kernel.isError && <Alert severity="warning" sx={{ mb: 2 }}>内核状态读取失败，暂时无法确认运行状态和端口。</Alert>}
      <Card sx={{ mb: 2, display: 'grid', gridTemplateColumns: { xs: 'repeat(2,1fr)', sm: 'repeat(4,1fr)' } }}>
        {summary.map(([label, value], i) => (
          <Box key={label} sx={{ px: 2.5, py: 2, borderLeft: 1, borderColor: 'divider' }}>
            <Typography variant="body2" color="text.secondary">{label}</Typography>
            <Typography variant="h4" sx={{ mt: .5, fontVariantNumeric: 'tabular-nums',
              color: typeof value === 'number' && value > 0 && i > 0 ? (i === 1 ? 'success.main' : 'warning.main') : 'text.primary' }}>
              {value}
            </Typography>
          </Box>
        ))}
      </Card>
      <Stack direction="row" sx={{ mb: 1.5, alignItems: 'center', flexWrap: 'wrap', gap: 1 }}>
        <ToggleButtonGroup size="small" exclusive value={attention ? 'issues' : 'all'} aria-label="节点筛选"
          onChange={(_, v) => { if (v) setAttention(v === 'issues'); }}>
          <ToggleButton value="all">全部节点</ToggleButton>
          <ToggleButton value="issues">待检查</ToggleButton>
        </ToggleButtonGroup>
        <Button size="small" sx={{ ml: 'auto' }} aria-pressed={addresses}
          onClick={() => setAddresses(!addresses)}>{addresses ? '隐藏地址' : '显示地址'}</Button>
      </Stack>
      {busy && <LinearProgress sx={{ mb: 1 }} />}
      <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 315px), 1fr))' }}>
        {shown.map(({ t, k, ports, running, pct, facts }) => (
          <Card component="article" key={t.code} sx={{ borderColor: t.low ? 'warning.main' : 'divider' }}>
            <CardContent sx={{ display: 'flex', flexDirection: 'column', height: '100%', boxSizing: 'border-box' }}>
              <Stack direction="row" sx={{ alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                <Box sx={{ flex: 1 }}>
                  <Typography variant="h6">{flagOf(t.code)} {t.code}</Typography>
                  <Typography variant="body2" color="text.secondary">{t.label}</Typography>
                </Box>
                <Chip size="small" variant="outlined" color={running ? 'success' : 'warning'}
                  label={running ? '内核运行中' : k?.active ? '内核未运行' : kernel.isLoading ? '读取中' : '内核未知'} />
              </Stack>
              {addresses && <Typography variant="body2" sx={{ mt: 1, fontFamily: 'monospace', overflowWrap: 'anywhere' }}>{t.address}</Typography>}
              <Divider sx={{ my: 2 }} />
              <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
                <Typography variant="body2" color="text.secondary">剩余流量</Typography>
                {t.low && <Chip size="small" color="warning" label="流量预警" />}
              </Stack>
              <Typography variant="h5" sx={{ my: .75, fontVariantNumeric: 'tabular-nums' }}>
                {t.remaining_gb == null ? '—' : t.remaining_gb.toLocaleString('zh-CN') + ' GB'}
                {t.quota_gb != null && <Typography component="span" variant="body2" color="text.secondary"> / {t.quota_gb.toLocaleString('zh-CN')} GB</Typography>}
              </Typography>
              {pct == null ? <Box sx={{ height: 7, bgcolor: 'divider', borderRadius: 1 }} /> : <LinearProgress aria-label={t.code + ' 已用流量'} variant="determinate" value={Math.min(100, pct)}
                color={t.low ? 'warning' : 'primary'} sx={{ height: 7, borderRadius: 1, bgcolor: 'divider' }} />}
              <Typography variant="caption" color="text.secondary">
                {t.error ? '用量查询失败' : pct == null ? '暂无用量数据' : `已用 ${t.used_gb?.toLocaleString('zh-CN')} GB（${Number(pct.toFixed(1))}%）`}
                {' · '}{SOURCE_LABEL[t.source ?? 'none'] ?? t.source}
              </Typography>
              <Box sx={{ my: 1.5 }}>
                <KV k="VLESS 端口" v={ports.join(' / ') || '未获取'} />
                <KV k="已建立连接" v={String(k?.stats?.established ?? '—')} />
                <KV k="供应商" v={PROVIDER_LABEL[t.provider ?? ''] ?? t.provider ?? '未标注'} />
                {t.provider === 'kuroit' && <KV k="厂商 API" v={KUROIT_STATUS[t.api_status ?? ''] ?? '未核验'} />}
                {t.source === 'kuroit' && t.quota_source && <KV k="额度来源"
                  v={t.quota_source === 'plan' ? '本地套餐配置' : 'Kuroit API'} />}
                <KV k={t.source === 'kiwivm' ? '计量起始（推算）' : '计量起始'} v={t.cycle_start || '未获取'} />
                <KV k="下次重置" v={t.next_cycle || '未获取'} />
                <KV k="接收 / 发送" v={t.rx_gb != null && t.tx_gb != null
                  ? `${t.rx_gb} GB / ${t.tx_gb} GB` : '暂无分项数据'} />
              </Box>
              <Stack direction="row" sx={{ gap: .75, flexWrap: 'wrap' }}>
                <Chip size="small" color={facts.encrypted ? 'primary' : 'warning'} variant="outlined"
                  label={facts.encrypted ? 'VLESS Encryption' : '入站加密未核验'} />
                {facts.transports.map(label => <Chip key={label} size="small" variant="outlined" label={label} />)}
                {!facts.complete && <Chip size="small" color="warning" variant="outlined" label="传输未核验" />}
              </Stack>
              {(t.provider === 'kuroit' || t.provider === 'kiwivm') && (
                <Box sx={{ mt: 'auto', pt: 2 }}>
                  <Divider sx={{ mb: 1 }} />
                  <Typography variant="caption" color="text.secondary">
                    {t.source === 'kiwivm' && !t.error ? '厂商总量为计费依据，收发分项按采样估算。'
                      : t.source === 'kuroit' ? '厂商接口已核对实例，流量按十进制 GB 展示。'
                      : t.source === 'vnstat' ? '当前使用节点收发流量估算，账单以厂商为准。'
                      : '流量暂不可用，请在厂商控制台核对。'}
                  </Typography>
                  <ProviderLinks provider={t.provider} />
                </Box>
              )}
            </CardContent>
          </Card>
        ))}
      </Box>
      {loaded && !busy && !shown.length && <Alert severity="info">{nodes.length ? '暂无待检查节点' : '尚未配置节点'}</Alert>}
      <Stack direction="row" sx={{ mt: 2, flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
        <Typography variant="body2" color="text.secondary" sx={{ flex: '1 1 240px' }}>
          内核状态来自服务进程，线路可用性需另行验证。
        </Typography>
        <Button component={RouterLink} to="/devices">设备与连接</Button>
        <Button component={RouterLink} to="/quota">每节点配额</Button>
        <Button component={RouterLink} to="/kernel">内核详情</Button>
      </Stack>
    </Box>
  );
}

function KV({ k, v, hot }: { k: string; v: string; hot?: boolean }) {
  return (
    <Stack direction="row" sx={{ justifyContent: 'space-between', gap: 2, '& > :first-child': { flexShrink: 0 }, py: 0.75, borderBottom: '1px solid rgba(255,255,255,.06)' }}>
      <Typography variant="body2" color="text.secondary">{k}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 600, color: hot ? 'primary.main' : 'text.primary', wordBreak: 'break-all', textAlign: 'right' }}>{v}</Typography>
    </Stack>
  );
}

function SettingsCard({ icon, title, to, link, children }: {
  icon: React.ReactNode; title: string; to: string; link: string; children: React.ReactNode;
}) {
  return (
    <Card component="section" aria-label={title}>
      <CardContent sx={{ p: { xs: 2, sm: 2.5 } }}>
        <Stack direction="row" sx={{ alignItems: 'center', flexWrap: 'wrap', gap: 1, mb: 1.5 }}>
          <Avatar variant="rounded" sx={{ width: 32, height: 32, bgcolor: 'rgba(244,197,66,.10)', color: 'primary.main' }}>
            {icon}
          </Avatar>
          <Typography variant="h6" component="h2">{title}</Typography>
          <Button component={RouterLink} to={to} size="small" sx={{ ml: 'auto' }} endIcon={<ArrowForwardRoundedIcon />}>{link}</Button>
        </Stack>
        {children}
      </CardContent>
    </Card>
  );
}

function PolicyEditor({ action, strikes }: { action: string; strikes: number }) {
  const save = useSetWatch();
  const [mode, setMode] = useState(action);
  const [count, setCount] = useState(String(strikes));
  const n = Number(count);
  const valid = Number.isInteger(n) && n >= 1 && n <= 20;
  const dirty = mode !== action || (mode === 'kick' && n !== strikes);
  return (
    <Stack spacing={1.5} sx={{ mt: 2 }}>
      <Stack direction="row" sx={{ flexWrap: 'wrap', alignItems: 'center', gap: 1.5 }}>
        <ToggleButtonGroup size="small" exclusive value={mode} aria-label="违规处置方式"
          disabled={save.isPending} onChange={(_, v) => { if (v) setMode(v); }}>
          <ToggleButton value="alert">只告警</ToggleButton>
          <ToggleButton value="kick">告警并断开连接</ToggleButton>
        </ToggleButtonGroup>
        {mode === 'kick' && <TextField size="small" type="number" label="连续违规次数"
          sx={{ width: 150 }} value={count} onChange={e => setCount(e.target.value)}
          error={!valid} helperText={valid ? undefined : '请输入 1 至 20 的整数'}
          slotProps={{ htmlInput: { min: 1, max: 20 } }} disabled={save.isPending} />}
      </Stack>
      {mode === 'kick' && dirty && <Alert severity="warning">保存后，达到阈值的连接可能被断开。</Alert>}
      {save.isError && <Alert severity="error">提交失败，请刷新核对已保存的策略。</Alert>}
      <Stack direction="row" spacing={1}>
        <Button variant="contained" size="small" disabled={!dirty || save.isPending || (mode === 'kick' && !valid)}
          onClick={() => save.mutate(mode === 'kick' ? { action: mode, strikes: n } : { action: mode })}>
          {save.isPending ? '保存中…' : '保存策略'}
        </Button>
        <Button size="small" disabled={!dirty || save.isPending}
          onClick={() => { setMode(action); setCount(String(strikes)); save.reset(); }}>取消更改</Button>
      </Stack>
    </Stack>
  );
}

export function Settings() {
  const me = useMe();
  const canWrite = useCanWrite();
  const manual = me.isSuccess && me.data.manual_only === true;
  const cfg = useAlertConfig();
  const traffic = useNodeTraffic();
  const kernel = useKernel();
  const enc = useEncryptionFacts();
  const w = cfg.isSuccess ? cfg.data.network_watch : undefined;
  const nodes = traffic.data?.nodes ?? [];
  const refreshing = [me, cfg, traffic, kernel].some(query => query.isFetching);
  const refresh = () => {
    for (const query of [me, cfg, traffic, kernel]) void query.refetch();
  };
  const editor = canWrite && w && (w.action === 'alert' || w.action === 'kick');
  const permission = !me.isSuccess ? '权限待核验' : manual ? '受控管理 · 策略只读' : canWrite ? '策略可编辑' : '策略只读';
  const action = w?.action === 'kick' ? '告警并断开连接' : w?.action === 'alert' ? '只告警 · 不断线' : '待核实';
  const state = (enabled?: boolean) => enabled == null ? '未获取' : enabled ? '已开启' : '已关闭';
  const updated = cfg.dataUpdatedAt && new Date(cfg.dataUpdatedAt).toLocaleTimeString('zh-CN', { hour12: false });

  return (
    <Stack spacing={2}>
      <Stack direction="row" sx={{ alignItems: 'center', flexWrap: 'wrap', gap: 1.5 }}>
        <Box sx={{ flex: '1 1 230px' }}>
          <Typography variant="h6">Arch-GPT VPN</Typography>
          <Typography variant="body2" color="text.secondary">
            PanAI-FreeVPN · {updated ? '策略读取于 ' + updated : '等待策略数据'}
          </Typography>
        </Box>
        <Chip size="small" label={permission} variant="outlined" color={manual ? 'primary' : 'default'} />
        <Button size="small" variant="outlined" startIcon={<RefreshRoundedIcon />} disabled={refreshing}
          onClick={refresh}>{refreshing ? '刷新中' : '刷新'}</Button>
      </Stack>
      <PasskeySettings />
      {manual && <Alert severity="info">
        {me.data?.can_write ? '可手动启停账号及管理来源封禁。' : '当前仅可查看配置。'}
        外部通知已暂停，面板不会自动断开连接。
      </Alert>}
      {(cfg.isLoading || me.isPending) && <LinearProgress />}
      {(cfg.isError || me.isError || (cfg.isSuccess && !w)) && (
        <Alert severity="warning">未获取入网策略或管理权限，请刷新后重试。</Alert>
      )}
      <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: 'minmax(0,1fr)', lg: 'repeat(2,minmax(0,1fr))' } }}>
        <SettingsCard icon={<SecurityRoundedIcon fontSize="small" />} title="入网策略" to="/devices" link="设备与连接">
          <KV k="适用范围" v={w?.groups == null ? '未获取' : w.groups + ' 个职能组'} />
          <KV k="地区" v={[w?.require?.cc, w?.require?.region].filter(Boolean).join(' · ') || '—'} />
          <KV k="运营商关键词" v={w?.require?.isp_keywords?.join(' / ') || '—'} />
          <KV k="已配置处置" v={action} />
          <KV k="断线阈值" v={w?.strikes ? '连续 ' + w.strikes + ' 次' + (w.action === 'alert' ? '（仅告警时不适用）' : '') : '—'} />
          {editor && <PolicyEditor key={w.action + '-' + w.strikes} action={w.action!} strikes={w.strikes ?? 3} />}
        </SettingsCard>
        <SettingsCard icon={<NotificationsRoundedIcon fontSize="small" />} title="告警与通知" to="/audit" link="安全审计">
          <KV k="告警总开关" v={state(cfg.isSuccess ? cfg.data.enabled : undefined)} />
          <KV k="入网监测配置" v={state(w?.enabled)} />
          <KV k="飞书渠道" v={!cfg.isSuccess || cfg.data.feishu_configured == null ? '未获取' : cfg.data.feishu_configured ? '已配置' : '未配置'} />
          <KV k="外部通知" v={manual ? '受控模式下已暂停' : '送达状态未核验'} hot={manual} />
          <KV k="通知对象" v={w ? `群内提醒 ${w.at_count ?? '—'} 人 · 私发 ${w.dm_count ?? '—'} 人` : '—'} />
        </SettingsCard>
        <SettingsCard icon={<MemoryRoundedIcon fontSize="small" />} title="节点与加密" to="/kernel" link="内核详情">
          {kernel.isError && <Alert severity="warning">内核信息读取失败，已显示的数据可能过期。</Alert>}
          <KV k="代理核心" v={enc.core} />
          <KV k="数据加密" v={enc.crypto} hot={enc.pq} />
          <KV k="传输安全" v={enc.transport} />
          <KV k="端口" v={enc.port} />
          <Stack direction="row" sx={{ alignItems: 'center', flexWrap: 'wrap', gap: .75, mt: 1.5 }}>
            {nodes.map(n => <Chip key={n.code} label={n.code} size="small" variant="outlined" />)}
            {!nodes.length && <Typography variant="body2">{traffic.isLoading ? '读取中…' : traffic.isError ? '节点读取失败' : '暂无节点'}</Typography>}
            <Button component={RouterLink} to="/nodes" size="small" sx={{ ml: 'auto' }}>查看节点</Button>
          </Stack>
        </SettingsCard>
        <SettingsCard icon={<QrCode2RoundedIcon fontSize="small" />} title="订阅与接入" to="/subs" link="订阅治理">
          <KV k="订阅域名" v="sub.vpn-origin.example" />
          <KV k="Windows" v="v2rayN · 导入订阅链接" />
          <KV k="移动端 / macOS" v="V2RayTun · 扫码或从剪贴板导入" />
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1.5 }}>
            订阅链接包含访问凭据。请向本人展示二维码，避免将链接发送到群聊。
          </Typography>
          <Stack direction="row" sx={{ mt: 1.5, flexWrap: 'wrap', gap: 1 }}>
            <Button component={RouterLink} to="/users" variant="outlined" size="small">用户管理</Button>
            <Button component={RouterLink} to="/quota" size="small">每节点配额</Button>
          </Stack>
        </SettingsCard>
      </Box>
    </Stack>
  );
}

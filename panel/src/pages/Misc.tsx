import { useState } from 'react';
import {
  Box, Card, CardContent, Typography, Stack, Chip, Grid, Avatar, Button, Alert,
  TextField, FormControlLabel, Checkbox, Divider, CircularProgress,
  ToggleButton, ToggleButtonGroup, MenuItem, Dialog, DialogActions, DialogContent, DialogTitle, LinearProgress,
} from '@mui/material';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { Link as RouterLink } from 'react-router-dom';
import ShoppingCartRoundedIcon from '@mui/icons-material/ShoppingCartRounded';
import RocketLaunchRoundedIcon from '@mui/icons-material/RocketLaunchRounded';
import { useKernel, useCanWrite, useAdmins, useStartDeploy, useDeployStatus, useNodeTraffic,
  useAlertConfig, useSetWatch } from '../lib/api';
import { useEncryptionFacts } from '../lib/facts';
import { GOLD_GRADIENT } from '../theme';

// 搬瓦工返佣链接：买机器走此链接（free-VPN 靠 VPS 返佣变现）
const BANDWAGON_AFFILIATE_URL = 'https://bandwagonhost.com/aff.php?aff=81547';
const NODE_CODE_RE = /^[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+$/;

export function Admins() {
  const { data, isLoading, isError } = useAdmins();
  if (isLoading) return <LinearProgress />;
  if (isError) return <Alert severity="error">无法读取管理员列表</Alert>;
  if (!data?.length) return <Alert severity="info">暂无管理员记录</Alert>;
  return (
    <Box>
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

// 节点一律由 /nodes/traffic/ 实时下发,不再在前端写死 —— 曾因写死而漏掉
// 2026-08-03 新增的 NZL-AKL-A1(面板上看不见,等于运维盲区)。
const FLAG: Record<string, string> = {
  USA: '🇺🇸', NLD: '🇳🇱', NZL: '🇳🇿', SGP: '🇸🇬', JPN: '🇯🇵',
  HKG: '🇭🇰', GBR: '🇬🇧', DEU: '🇩🇪', KOR: '🇰🇷', TWN: '🇹🇼',
};
const flagOf = (code?: string) => FLAG[(code ?? '').slice(0, 3)] ?? '🌐';
const PROVIDER_LABEL: Record<string, string> = {
  kiwivm: '搬瓦工 · 有厂商 API',
  kuroit: 'Kuroit · 仅网页控制台',
};
const SOURCE_LABEL: Record<string, string> = {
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
  const [register, setRegister] = useState(true);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => {
    setConfirmed(false);
    setF({ ...f, ...(k === 'provider' ? { api_key: '', root_password: '', veid: '', ip: '' } : {}), [k]: e.target.value });
  };

  const phase = status.data?.status; // queued | running | done | undefined
  const busy = start.isPending || (!!jobId && phase !== 'done');
  const codeOk = NODE_CODE_RE.test(f.node_code.toUpperCase());
  // Kuroit 没有 API,重装由操作者在网页控制台自己完成,面板只接管 SSH 部署那一半,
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
        register,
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
            <MenuItem value="kuroit">Kuroit · 仅网页控制台</MenuItem>
          </TextField>
          {!isKuroit && (
            <Button
              variant="outlined" startIcon={<ShoppingCartRoundedIcon />}
              href={BANDWAGON_AFFILIATE_URL} target="_blank" rel="noopener"
            >
              购买搬瓦工 VPS（返佣链接）
            </Button>
          )}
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
          仅在确认目标机器后填写部署凭据。关闭窗口会清空输入内容。
        </Typography>
    </Box>
  );
}

export function Nodes() {
  const traffic = useNodeTraffic();
  const kernel = useKernel();
  const canDeploy = useCanWrite();
  const [jobId, setJobId] = useState<string | null>(null);
  const [deploy, setDeploy] = useState(false);
  const [addresses, setAddresses] = useState(false);
  const [attention, setAttention] = useState(false);
  const busy = traffic.isFetching || kernel.isFetching;
  const nodes = (traffic.data?.nodes ?? []).map(t => {
    const matches = kernel.data?.nodes?.filter(k => k.code === t.code) ?? [];
    const k = !kernel.isError && matches.length === 1 && matches[0].ok !== false ? matches[0] : undefined;
    const ports = [...new Set((k?.inbounds ?? []).filter(i => i.protocol === 'vless' && i.port).map(i => i.port))];
    const running = k?.active === 'active';
    const pct = t.quota_gb && t.quota_gb > 0 && t.used_gb != null
      ? Math.max(0, t.used_gb / t.quota_gb * 100) : null;
    const issue = !!t.low || !!t.error || pct == null || t.remaining_gb == null ||
      !t.vless_encryption || !t.transport_security || !ports.length || !running;
    return { t, k, ports, running, pct, issue };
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
        <Button variant="contained" disabled={!canDeploy} startIcon={<RocketLaunchRoundedIcon />}
          sx={{ display: !canDeploy ? { xs: 'none', sm: 'inline-flex' } : 'inline-flex' }}
          onClick={() => setDeploy(true)}>{jobId ? '查看部署任务' : '部署新节点'}</Button>
      </Stack>
      {!canDeploy && <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        当前管理权限不含节点部署。
      </Typography>}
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
        {shown.map(({ t, k, ports, running, pct }) => (
          <Card component="article" key={t.code} sx={{ borderColor: t.low ? 'warning.main' : 'divider' }}>
            <CardContent>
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
                {t.error ? '用量查询失败' : pct == null ? '暂无用量数据' : '已用 ' + Number(pct.toFixed(1)) + '%'}
                {' · '}{SOURCE_LABEL[t.source ?? 'none'] ?? t.source}
              </Typography>
              <Box sx={{ my: 1.5 }}>
                <KV k="VLESS 端口" v={ports.join(' / ') || '未获取'} />
                <KV k="已建立连接" v={String(k?.stats?.established ?? '—')} />
                <KV k="供应商" v={PROVIDER_LABEL[t.provider ?? ''] ?? t.provider ?? '未标注'} />
              </Box>
              <Stack direction="row" sx={{ gap: .75, flexWrap: 'wrap' }}>
                <Chip size="small" color={t.vless_encryption ? 'primary' : 'warning'} variant="outlined"
                  label={t.vless_encryption ? 'VLESS Encryption' : '加密参数缺失'} />
                <Chip size="small" variant="outlined" label={t.transport_security?.toUpperCase() || '传输安全未标注'} />
              </Stack>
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
    <Stack direction="row" sx={{ justifyContent: 'space-between', py: 0.75, borderBottom: '1px solid rgba(255,255,255,.06)' }}>
      <Typography variant="body2" color="text.secondary">{k}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 600, color: hot ? 'primary.main' : 'text.primary', wordBreak: 'break-all', textAlign: 'right' }}>{v}</Typography>
    </Stack>
  );
}

export function Settings() {
  const canWrite = useCanWrite();
  const enc = useEncryptionFacts();
  // 节点列表实时取自 /nodes/traffic/,不再写死 —— 写死会漏掉后来新增的节点
  const nodes = useNodeTraffic().data?.nodes ?? [];
  const nodeList = nodes.length ? nodes.map((n) => n.code).join(' / ') : '读取中…';
  const cfg = useAlertConfig();
  const setWatch = useSetWatch();
  const w = cfg.data?.network_watch;
  return (
    <Box>
      <Grid container spacing={2}>
        <Grid size={{ xs: 12 }}>
          <Card sx={{ borderLeft: 6, borderColor: w?.action === 'kick' ? 'error.main' : 'warning.main' }}>
            <CardContent>
              <Typography variant="h6" sx={{ mb: 0.5 }}>入网策略 · 违规处置</Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                此处可调整违规处置方式与触发次数。适用范围和判定条件由服务端配置。
              </Typography>
              <Stack direction="row" spacing={1} sx={{ mb: 2, flexWrap: 'wrap' }} useFlexGap>
                <Chip size="small" label={`作用范围 ${w?.groups ?? '—'} 个职能组`} />
                <Chip size="small" label={`判据 ${w?.require?.cc ?? '—'} · ${w?.require?.region ?? '—'} · ${(w?.require?.isp_keywords ?? []).join('/') || '—'}`} />
                <Chip size="small" label={`群内 @ ${w?.at_count ?? 0} 人 · 私发 ${w?.dm_count ?? 0} 人`} />
              </Stack>

              <Stack direction="row" spacing={2} sx={{ mb: 1.5, flexWrap: 'wrap', alignItems: 'center' }} useFlexGap>
                <ToggleButtonGroup size="small" exclusive value={w?.action ?? 'alert'}
                  onChange={(_, v) => v && setWatch.mutate({ action: v })}
                  disabled={!canWrite || setWatch.isPending || cfg.isLoading}>
                  <ToggleButton value="alert">只告警 · 不断线</ToggleButton>
                  <ToggleButton value="kick">告警并断开连接</ToggleButton>
                </ToggleButtonGroup>

                <TextField size="small" type="number" label="连续几次后处置"
                  sx={{ width: 150 }}
                  value={w?.strikes ?? 3}
                  onChange={(e) => {
                    const n = Number(e.target.value);
                    if (n >= 1 && n <= 20) setWatch.mutate({ strikes: n });
                  }}
                  slotProps={{ htmlInput: { min: 1, max: 20 } }}
                  disabled={!canWrite || setWatch.isPending || cfg.isLoading} />
              </Stack>

              {w?.action === 'kick' ? (
                <Alert severity="error">
                  当前会<strong>断开连接</strong>：同一账号同一 IP 连续 {w?.strikes ?? 3} 次违规即被踢下线。
                  被踢的人不会知道原因，改用合规网络后可自行重连。开启前请先通知到人。
                </Alert>
              ) : (
                <Alert severity="info">
                  当前<strong>只告警不断线</strong>：违规照常记录并推送飞书，但不影响任何人上网。
                  适合刚调整判据、还没通知到人的阶段。
                </Alert>
              )}
              {setWatch.isError && (
                <Alert severity="error" sx={{ mt: 1 }}>
                  提交失败：{String((setWatch.error as Error)?.message ?? setWatch.error)}
                </Alert>
              )}
            </CardContent>
          </Card>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card><CardContent>
            <Typography variant="h6" sx={{ mb: 1 }}>品牌 / 部署</Typography>
            <Stack spacing={0.5}>
              <KV k="产品" v="Arch-GPT VPN" />
              <KV k="内核" v="PanAI-FreeVPN" />
              <KV k="管理引擎" v="自研后端 · 直管 Xray" hot />
              <KV k="代理核心" v={enc.core} />
              <KV k="数据加密" v={enc.crypto} hot={enc.pq} />
              <KV k="传输安全" v={enc.reality} />
              <KV k="端口" v={enc.port} />
              <KV k="节点" v={enc.nodes} />
            </Stack>
          </CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card><CardContent>
            <Typography variant="h6" sx={{ mb: 1 }}>订阅 / 接入</Typography>
            <Stack spacing={0.5}>
              <KV k="订阅域名" v="sub.vpn-origin.example" />
              <KV k="Windows 客户端" v="v2rayN（更新 Xray core 后导入订阅）" />
              <KV k="移动/macOS 客户端" v="V2RayTUN（扫码或剪贴板导入）" />
              <KV k="节点" v={nodeList} />
            </Stack>
            <Alert severity="info" sx={{ mt: 2 }}>
              在「用户管理」新增成员后,点该用户的<b>复制订阅链接</b>发给对方；Windows 粘到 v2rayN 订阅设置，移动端/macOS 可扫码。
            </Alert>
          </CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12 }}>
          <Card><CardContent>
            <Typography variant="h6" sx={{ mb: 1 }}>后续增强</Typography>
            <Typography variant="body2" color="text.secondary">
              自定义订阅模板、节点级主动探活和更细粒度的账号策略仍在规划中；
              连接画像、IP 黑名单、订阅审计与流量统计已在左侧导航提供。
            </Typography>
          </CardContent></Card>
        </Grid>
      </Grid>
    </Box>
  );
}

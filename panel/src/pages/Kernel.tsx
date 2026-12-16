// PanAI-FreeVPN — 内核(Xray 配置面的实时视图)
// Copyright (C) 2021 PanAI
//
// xtls.github.io 讲的是"字段可以怎么写";这一页回答的是"USA-LAX-A1 / USA-LAX-A2 /
// NZL-AKL-A1 此刻究竟怎么写的、是否真的生效、四台是否真的各自独立"。
//
// 最上面那张「密钥独立性」卡片是这一页存在的理由:四台的 ML-KEM-768 密钥与 REALITY
// 私钥指纹必须两两不同。一台被攻破不等于四台被攻破 —— 这里给的是可复核的证据,
// 不是一句承诺。指纹是 SHA-256 前 12 位,私钥原值永不离开节点。
import { useMemo } from 'react';
import {
  Alert, Box, Card, CardContent, Chip, Divider, Stack, Table, TableBody, TableCell,
  TableHead, TableRow, Tooltip, Typography, Button, LinearProgress,
} from '@mui/material';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import VerifiedUserRoundedIcon from '@mui/icons-material/VerifiedUserRounded';
import ReportProblemRoundedIcon from '@mui/icons-material/ReportProblemRounded';
import { useKernel } from '../lib/api';

const GB = 1024 ** 3;
const fmt = (n?: number) => (n == null ? '—' : `${(n / GB).toFixed(2)} GB`);

function Section({ title, hint, children }: {
  title: string; hint?: string; children: React.ReactNode;
}) {
  return (
    <Card sx={{ mt: 2 }}>
      <CardContent>
        <Typography variant="h6" sx={{ fontWeight: 800 }}>{title}</Typography>
        {hint && (
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, mb: 1.5 }}>
            {hint}
          </Typography>
        )}
        {children}
      </CardContent>
    </Card>
  );
}

/** 指纹:等宽显示,鼠标悬停说明它是什么、为什么只给指纹。 */
function Fp({ v }: { v?: string | null }) {
  if (!v) return <Typography variant="caption" color="text.secondary">—</Typography>;
  return (
    <Tooltip title="私钥的 SHA-256 前 12 位。原值留在节点上,不经面板、不入日志。各节点应使用独立密钥。">
      <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>{v.replace('sha256:', '')}</Typography>
    </Tooltip>
  );
}

export default function Kernel() {
  const { data, isLoading, isError, error, refetch, isFetching } = useKernel();
  const nodes = useMemo(() => data?.nodes ?? [], [data?.nodes]);
  const a = data?.assurance;
  const complete = !!a && a.nodes_total > 0 && a.nodes_ok === a.nodes_total;
  const reused = a?.keys_distinct === false || Object.keys(a?.shared_keys ?? {}).length > 0;
  const verified = complete && a?.keys_distinct && !reused;

  // 四台内核版本是否一致 —— 版本分叉会让"同一套参数在四台行为一致"这个前提失效。
  const versions = useMemo(() => {
    const m = new Map<string, string[]>();
    nodes.forEach((n) => {
      const v = (n.version ?? '').split(' ')[1] ?? '未知';
      m.set(v, [...(m.get(v) ?? []), n.code]);
    });
    return [...m.entries()];
  }, [nodes]);

  if (isLoading) return <LinearProgress />;
  if (isError) return <Alert severity="error">读取内核视图失败：{String((error as Error)?.message ?? error)}</Alert>;

  return (
    <Box>
      <Stack direction="row" sx={{ mb: 1, alignItems: 'center' }}>
        <Typography variant="body2" color="text.secondary" sx={{ flex: 1 }}>
          共 {nodes.length} 个节点 · 数据来自 Xray 配置及 StatsService，每 2 分钟刷新。
        </Typography>
        <Button size="small" startIcon={<RefreshRoundedIcon />} disabled={isFetching}
          onClick={() => refetch()}>
          {isFetching ? '正在采集…' : '强制刷新'}
        </Button>
      </Stack>

      {/* ── 密钥独立性:这一页的核心断言 ───────────────────────────────── */}
      <Card sx={{ borderLeft: 6, borderColor: verified ? 'success.main' : reused ? 'error.main' : 'warning.main' }}>
        <CardContent>
          <Stack direction="row" spacing={1.5} sx={{ alignItems: 'flex-start' }}>
            {verified
              ? <VerifiedUserRoundedIcon color="success" />
              : <ReportProblemRoundedIcon color={reused ? "error" : "warning"} />}
            <Box sx={{ flex: 1 }}>
              <Typography variant="h6" sx={{ fontWeight: 800 }}>
                {verified ? '未发现跨节点密钥复用' : reused ? '发现跨节点密钥复用，请立即检查' : '密钥独立性待核验'}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
                {verified ? '不同节点之间未发现相同的加密密钥或 REALITY 私钥指纹。' : reused ? '请核对下方共用密钥指纹的节点。' : '节点或指纹信息不完整，暂时无法确认全部节点。'}
                {!!a?.local_repeats && ` 有 ${a.local_repeats} 组指纹仅在同一节点的多个入站出现。`}
              </Typography>
              {reused && (
                <Box sx={{ mt: 1 }}>
                  {Object.entries(a?.shared_keys ?? {}).map(([fp, codes]) => (
                    <Alert key={fp} severity="error" sx={{ mt: 0.5 }}>
                      指纹 {fp.replace('sha256:', '')} 被这些节点共用：{codes.join('、')}
                    </Alert>
                  ))}
                </Box>
              )}
              <Stack direction="row" spacing={1} sx={{ mt: 1.5, flexWrap: 'wrap' }} useFlexGap>
                <Chip size="small" color={complete ? 'success' : 'warning'}
                  label={`节点采集 ${a?.nodes_ok ?? 0}/${a?.nodes_total ?? 0}`} />
                <Chip size="small"
                  color={!complete ? 'warning' : (a?.post_quantum_nodes?.length ?? 0) === (a?.nodes_total ?? 0) ? 'success' : 'error'}
                  label={`后量子 ML-KEM-768：${a?.post_quantum_nodes?.length ?? 0}/${a?.nodes_total ?? 0} 台已启用`} />
                {versions.length > 1 && (
                  <Chip size="small" color="warning"
                    label={`内核版本分叉：${versions.map(([v, c]) => `${v}(${c.length}台)`).join(' · ')}`} />
                )}
              </Stack>
            </Box>
          </Stack>
        </CardContent>
      </Card>

      {/* ── 入站与加密 ─────────────────────────────────────────────────── */}
      <Section title="入站与加密"
        hint="每台节点对外提供服务的入口。security=reality 表示握手伪装成 serverNames 里那个真实站点；加密方案里的 mlkem768 即后量子密钥封装。">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>节点</TableCell><TableCell>入站</TableCell><TableCell>协议 / 端口</TableCell>
              <TableCell>传输 / 安全</TableCell><TableCell>加密方案</TableCell>
              <TableCell>加密密钥指纹</TableCell><TableCell>REALITY 私钥指纹</TableCell>
              <TableCell>伪装目标</TableCell><TableCell align="right">账号数</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {nodes.flatMap((n) => (n.inbounds ?? [])
              .filter((i) => i.protocol !== 'dokodemo-door')
              .map((i) => (
                <TableRow key={`${n.code}-${i.tag}`}>
                  <TableCell><b>{n.code}</b></TableCell>
                  <TableCell>{i.tag}</TableCell>
                  <TableCell>{i.protocol} : {i.port}</TableCell>
                  <TableCell>
                    <Chip size="small" label={i.network ?? '—'} sx={{ mr: 0.5 }} />
                    <Chip size="small" color={i.security === 'reality' ? 'success' : 'default'}
                      label={i.security ?? '无'} />
                  </TableCell>
                  <TableCell>
                    {i.encryption?.post_quantum
                      ? <Chip size="small" color="success" label={i.encryption.scheme} />
                      : <Chip size="small" color="error" label={i.encryption?.scheme ?? '未加密'} />}
                  </TableCell>
                  <TableCell><Fp v={i.encryption?.key_fp} /></TableCell>
                  <TableCell><Fp v={i.reality?.privateKey_fp} /></TableCell>
                  <TableCell>{i.reality?.dest ?? '—'}</TableCell>
                  <TableCell align="right">{i.clients ?? 0}</TableCell>
                </TableRow>
              )))}
          </TableBody>
        </Table>
      </Section>

      {/* ── 内核计量 ───────────────────────────────────────────────────── */}
      <Section title="内核计量"
        hint="流量来自各节点的 StatsService，连接数按已建立的连接统计。">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>节点</TableCell><TableCell>Xray 版本</TableCell><TableCell>进程</TableCell>
              <TableCell align="right">入站上行</TableCell><TableCell align="right">入站下行</TableCell>
              <TableCell align="right">已建立连接</TableCell><TableCell align="right">客户端 IP</TableCell>
              <TableCell>启动于</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {nodes.map((n) => {
              const ib = Object.values(n.stats?.inbound ?? {})
                .reduce((acc, v) => ({ up: acc.up + (v.uplink ?? 0), down: acc.down + (v.downlink ?? 0) }),
                        { up: 0, down: 0 });
              return (
                <TableRow key={n.code}>
                  <TableCell><b>{n.code}</b></TableCell>
                  <TableCell>{(n.version ?? '').split(' ')[1] ?? '—'}</TableCell>
                  <TableCell>
                    <Chip size="small" color={n.active === 'active' ? 'success' : 'error'}
                      label={n.active === 'active' ? '运行中' : n.active ?? '未知'} />
                  </TableCell>
                  <TableCell align="right">{fmt(ib.up)}</TableCell>
                  <TableCell align="right">{fmt(ib.down)}</TableCell>
                  <TableCell align="right">{n.stats?.established ?? '—'}</TableCell>
                  <TableCell align="right">{n.stats?.client_ips ?? '—'}</TableCell>
                  <TableCell>
                    <Typography variant="caption">{n.started || '—'}</Typography>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </Section>

      {/* ── 路由与策略 ─────────────────────────────────────────────────── */}
      <Section title="路由与策略"
        hint="节点侧的转发规则与统计策略。策略里的 statsUser* 决定了内核是否逐账号计数——每节点配额能成立，靠的就是这几个开关。">
        {nodes.map((n) => (
          <Box key={n.code} sx={{ mb: 2 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>{n.code}</Typography>
            <Stack direction="row" spacing={1} sx={{ my: 0.5, flexWrap: 'wrap' }} useFlexGap>
              <Chip size="small" label={`domainStrategy: ${n.routing?.domainStrategy ?? '默认'}`} />
              <Chip size="small" label={`规则 ${n.routing?.rules?.length ?? 0} 条`} />
              <Chip size="small" label={`出站 ${n.outbounds?.length ?? 0} 个`} />
              <Chip size="small" label={`日志级别 ${n.log?.loglevel ?? '默认'}`} />
              <Chip size="small"
                color={n.policy?.levels?.['0']?.statsUserUplink ? 'success' : 'warning'}
                label={n.policy?.levels?.['0']?.statsUserUplink ? '逐账号计数：开' : '逐账号计数：关'} />
              <Chip size="small"
                color={n.policy?.levels?.['0']?.statsUserOnline ? 'success' : 'default'}
                label={n.policy?.levels?.['0']?.statsUserOnline ? '在线数统计：开' : '在线数统计：关'} />
            </Stack>
            <Divider />
          </Box>
        ))}
      </Section>

      {nodes.some((n) => !n.ok) && (
        <Alert severity="warning" sx={{ mt: 2 }}>
          以下节点采集失败，页面上它们的数据不完整：
          {nodes.filter((n) => !n.ok).map((n) => ` ${n.code}(${n.error ?? '未知原因'})`).join('；')}
        </Alert>
      )}
    </Box>
  );
}

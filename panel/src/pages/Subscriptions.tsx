// PanAI-FreeVPN — 用户与订阅
// Copyright (C) 2021 PanAI
//
// 订阅有两种取用地址,面向不同客户端能力:
//   vless 链接列表  <sub>        —— 所有 Xray 系客户端通用
//   Xray 完整配置   <sub>.json   —— 内含 observatory + leastPing 自动选路,
//                                  节点失效由客户端内核自动切换,无需人工
// 交付方式用二维码而不是发长链接:链接一旦进聊天窗口就可能被预取或转发。
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Box, Card, CardContent, Typography, Table, TableBody, TableCell, TableHead,
  TableRow, Chip, Stack, TextField, InputAdornment, Button, IconButton, Tooltip,
  Dialog, DialogTitle, DialogContent, DialogActions, Snackbar, LinearProgress,
  Alert, DialogContentText, Tabs, Tab,
} from '@mui/material';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import QrCode2RoundedIcon from '@mui/icons-material/QrCode2Rounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import AutorenewRoundedIcon from '@mui/icons-material/AutorenewRounded';
import QRCode from 'qrcode';
import { downloadPortal } from '../lib/memberPortal';
import { quotaLabel, useCanWrite, useUsers, useRotateSub, type ApiUser } from '../lib/api';

const EMPTY_USERS: ApiUser[] = [];

/** 二维码对话框:扫码即导入,避免把长链接贴进聊天工具。 */
function QrDialog({ user, onClose }: { user: ApiUser | null; onClose: () => void }) {
  const [tab, setTab] = useState(0);
  const [error, setError] = useState(false);
  const ref = useRef<HTMLCanvasElement | null>(null);
  const links = useMemo(() => [
    { label: 'vless 链接列表(通用)', url: user?.sub_urls?.links ?? user?.sub_url ?? '' },
    { label: 'Xray 完整配置(自动选路)', url: user?.sub_urls?.xray_config ?? '' },
  ].filter((item) => !!item.url), [user]);
  const current = links[tab]?.url ?? '';

  useEffect(() => { setTab(0); setError(false); }, [user?.uuid]);

  useEffect(() => {
    if (!ref.current || !current) return;
    QRCode.toCanvas(ref.current, current, { width: 260, margin: 1 }).catch(() => {});
  }, [current, tab]);

  return (
    <Dialog open={!!user} onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle>{user?.name} · 订阅二维码</DialogTitle>
      <DialogContent>
        {error && <Alert severity="error">无法生成成员门户，请核对 HTTPS 订阅地址。</Alert>}
        <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="fullWidth" sx={{ mb: 2 }}>
          {links.map((l) => <Tab key={l.label} label={l.label} sx={{ fontSize: '.72rem' }} />)}
        </Tabs>
        <Box sx={{ display: 'grid', placeItems: 'center', mb: 2 }}>
          <canvas ref={ref} />
        </Box>
        <TextField fullWidth size="small" value={current} slotProps={{ input: { readOnly: true } }} />
        {tab === 1 && (
          <Alert severity="info" sx={{ mt: 2 }}>
            完整配置内含自动选路(leastPing)：节点失效或变慢时客户端内核自行切换。
            仅多节点订阅有效果，单节点订阅无可切之处。
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        <Button disabled={!user?.sub_urls?.links} onClick={() => {
          setError(false);
          if (user?.sub_urls?.links) downloadPortal(user.sub_urls.links).catch(() => setError(true));
        }}>下载成员门户</Button>
        <Button startIcon={<ContentCopyRoundedIcon />}
          onClick={() => navigator.clipboard?.writeText(current)}>复制地址</Button>
        <Button onClick={onClose}>关闭</Button>
      </DialogActions>
    </Dialog>
  );
}

export default function Subscriptions() {
  const canWrite = useCanWrite();
  const { data, isLoading, isError, error } = useUsers();
  const rotate = useRotateSub();
  const [q, setQ] = useState('');
  const [qr, setQr] = useState<ApiUser | null>(null);
  const [confirm, setConfirm] = useState<ApiUser | null>(null);
  const [toast, setToast] = useState('');

  const users = data ?? EMPTY_USERS;
  const filtered = useMemo(() => {
    const k = q.trim().toLowerCase();
    if (!k) return users;
    return users.filter((u) => [u.name, u.comment, u.role, u.uuid]
      .filter(Boolean).some((v) => String(v).toLowerCase().includes(k)));
  }, [users, q]);

  return (
    <Box>
      {isLoading && <LinearProgress sx={{ mb: 2 }} />}
      {isError && <Alert severity="error" sx={{ mb: 2 }}>用户列表读取失败：{(error as Error).message}</Alert>}
      <Alert severity="warning" sx={{ mb: 2 }}>
        订阅地址等同于凭据。请用二维码交付，不要把链接贴进微信等聊天工具
        —— 链接可能被平台预取或被转发；一旦怀疑外泄，立即「换发」。
      </Alert>

      <Card>
        <CardContent>
          <TextField
            fullWidth size="small" type="search" label="搜索用户、角色或备注"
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
                <TableCell>用户</TableCell>
                <TableCell>角色</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>流量配额</TableCell>
                <TableCell>订阅地址</TableCell>
                <TableCell align="right">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filtered.map((u) => (
                <TableRow key={u.uuid} hover>
                  <TableCell>
                    <Typography sx={{ fontWeight: 600 }}>{u.name}</Typography>
                    <Typography variant="caption" color="text.secondary">{u.comment || '—'}</Typography>
                  </TableCell>
                  <TableCell>{u.role || '—'}</TableCell>
                  <TableCell>
                    {u.enable === false
                      ? <Chip size="small" color="warning" label="已停用" />
                      : <Chip size="small" color="success" variant="outlined" label="启用" />}
                  </TableCell>
                  <TableCell>
                    {quotaLabel(u)}
                  </TableCell>
                  <TableCell>
                    {u.sub_url
                      ? <Stack direction="row" spacing={0.5}>
                          <Chip size="small" variant="outlined" label="vless 链接" />
                          {u.sub_urls?.xray_config && <Chip size="small" variant="outlined" label="Xray 配置" />}
                        </Stack>
                      : <Typography variant="caption" color="text.secondary">未生成</Typography>}
                  </TableCell>
                  <TableCell align="right">
                    <Tooltip title="二维码交付">
                      <span>
                        <IconButton size="small" disabled={!u.sub_url} onClick={() => setQr(u)}>
                          <QrCode2RoundedIcon fontSize="small" />
                        </IconButton>
                      </span>
                    </Tooltip>
                    <Tooltip title="换发订阅(旧地址立即失效)">
                      <span>
                        <IconButton size="small" color="error" disabled={!canWrite || !u.sub_url}
                          onClick={() => setConfirm(u)}>
                          <AutorenewRoundedIcon fontSize="small" />
                        </IconButton>
                      </span>
                    </Tooltip>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          </Box>
        </CardContent>
      </Card>

      <QrDialog user={qr} onClose={() => setQr(null)} />

      <Dialog open={!!confirm} onClose={() => setConfirm(null)}>
        <DialogTitle>换发订阅 · {confirm?.name}</DialogTitle>
        <DialogContent>
          <DialogContentText>
            生成新订阅地址并向当前配置的全部订阅副本同步撤销旧地址。
            只有所有副本都确认撤销后，旧链接才可视为失效；该用户需重新扫码导入，
            否则订阅停止更新(已导入节点仍可用，不会立即断网)。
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
                  : `已生成新地址，但 ${r.sync.failed_nodes.length} 个副本撤销失败，请立即人工处理`),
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

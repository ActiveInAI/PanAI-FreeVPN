import { useState, useEffect } from 'react';
import {
  Box, Card, Chip, LinearProgress, Typography, Stack, Button, IconButton, Tooltip,
  Dialog, DialogTitle, DialogContent, DialogActions, TextField, Snackbar, Alert, MenuItem,
} from '@mui/material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import PersonAddRoundedIcon from '@mui/icons-material/PersonAddRounded';
import AssignmentIndRoundedIcon from '@mui/icons-material/AssignmentIndRounded';
import DeleteRoundedIcon from '@mui/icons-material/DeleteRounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import QrCode2RoundedIcon from '@mui/icons-material/QrCode2Rounded';
import BlockRoundedIcon from '@mui/icons-material/BlockRounded';
import CheckCircleRoundedIcon from '@mui/icons-material/CheckCircleRounded';
import QRCode from 'qrcode';
import { useCanWrite,
  useUsers, useCreateUser, useDeleteUser, useUpdateUser, type ApiUser,
} from '../lib/api';
import BulkRegister from '../components/BulkRegister';

export default function Users() {
  const canWrite = useCanWrite();
  const canToggle = useCanWrite('account');
  const { data, isLoading, isError } = useUsers();
  const create = useCreateUser();
  const del = useDeleteUser();
  const update = useUpdateUser();
  const [qrUser, setQrUser] = useState<ApiUser | null>(null);
  const [qrImg, setQrImg] = useState('');

  useEffect(() => {
    const link = qrUser?.sub_url || qrUser?.subscription;
    if (link) {
      QRCode.toDataURL(link, { width: 300, margin: 1, errorCorrectionLevel: 'M' })
        .then(setQrImg).catch(() => setQrImg(''));
    } else {
      setQrImg('');
    }
  }, [qrUser]);

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [bulkOpen, setBulkOpen] = useState(false);
  const [form, setForm] = useState({ name: '', comment: '', role: 'business', usage_limit_GB: '', package_days: '' });
  const [toast, setToast] = useState<{ msg: string; sev: 'success' | 'error' } | null>(null);

  function copy(text?: string) {
    if (!text) return;
    navigator.clipboard.writeText(text)
      .then(() => setToast({ msg: '订阅链接已复制', sev: 'success' }))
      .catch(() => setToast({ msg: '复制失败', sev: 'error' }));
  }

  async function submit() {
    try {
      await create.mutateAsync({
        name: form.name.trim() || undefined,
        comment: form.comment.trim() || undefined,
        role: form.role,
        usage_limit_GB: form.usage_limit_GB ? Number(form.usage_limit_GB) : 0,
        package_days: form.package_days ? Number(form.package_days) : undefined,
      } as Partial<ApiUser>);
      setOpen(false);
      setForm({ name: '', comment: '', role: 'business', usage_limit_GB: '', package_days: '' });
      setToast({ msg: '用户已创建', sev: 'success' });
    } catch (e) {
      setToast({ msg: '创建失败：' + (e as Error).message, sev: 'error' });
    }
  }

  async function remove(u: ApiUser) {
    if (!confirm(`确定删除用户「${u.name}」？该用户的连接将立即失效。`)) return;
    try {
      await del.mutateAsync(u.uuid);
      setToast({ msg: '用户已删除', sev: 'success' });
    } catch (e) {
      setToast({ msg: '删除失败：' + (e as Error).message, sev: 'error' });
    }
  }

  async function toggle(u: ApiUser) {
    try {
      await update.mutateAsync({ uuid: u.uuid, enable: !u.enable });
      setToast({ msg: u.enable ? '已停用' : '已启用', sev: 'success' });
    } catch (e) {
      setToast({ msg: '操作失败：' + (e as Error).message, sev: 'error' });
    }
  }

  const cols: GridColDef<ApiUser>[] = [
    { field: 'name', headerName: '用户名', flex: 1, minWidth: 120 },
    {
      // 原先这里是"角色 / 默认节点"。生产里 roles 的 dev 与 business 都覆盖
      // 全部四个节点,而且 229 个账号全是 business —— 那一列对每一行都在说
      // 同一句假话,换成归属信息。
      //
      // 归属暂不落到具体人员:现行口径就是按编号称呼(管理专用-001、开发专用-002)。
      // 所以未登记不是待办、不标警色 —— 把既定做法显示成"缺失",会让人去补一件
      // 本来就没打算做的事。需要落到人时用「批量登记归属」填,这一列自然会变。
      field: 'owner', headerName: '归属 / 设备', width: 170, sortable: true,
      renderCell: (p) => {
        const o = p.row.owner || '';
        const d = p.row.device || '';
        if (!o && !d) {
          return <Typography variant="caption" color="text.secondary">按编号称呼</Typography>;
        }
        return (
          <Box sx={{ lineHeight: 1.3, py: 0.5 }}>
            <Typography variant="body2" sx={{ fontWeight: 600 }}>{o || '—'}</Typography>
            <Typography variant="caption" color="text.secondary">{d || '按编号称呼'}</Typography>
          </Box>
        );
      },
    },
    {
      field: 'usage', headerName: '用量 / 限额', flex: 1.1, minWidth: 170, sortable: false,
      renderCell: (p) => {
        const used = p.row.current_usage_GB ?? 0;
        const lim = p.row.usage_limit_GB ?? 0;
        const pct = lim ? Math.min(100, (used / lim) * 100) : 0;
        return (
          <Box sx={{ width: '100%' }}>
            <Typography variant="caption">{used.toFixed(2)} / {lim || '∞'} GB</Typography>
            <LinearProgress variant="determinate" value={pct} sx={{ height: 6, borderRadius: 4 }}
              color={pct > 90 ? 'error' : 'primary'} />
          </Box>
        );
      },
    },
    {
      field: 'remaining_days', headerName: '剩余天数', width: 100,
      renderCell: (p) => {
        const d = p.row.remaining_days;
        if (d == null) return <Chip size="small" label="∞" />;
        return <Chip size="small" color={d <= 3 ? 'error' : d <= 7 ? 'warning' : 'default'} label={`${d} 天`} />;
      },
    },
    {
      field: 'is_active', headerName: '连接状态', width: 150,
      renderCell: (p) => {
        if (!p.row.enable) return <Chip size="small" variant="outlined" label="○ 停用" />;
        if (p.row.is_active) {
          const nodes = (p.row.online_nodes ?? []).join('/') || '在线';
          return <Chip size="small" color="success" label={`● 在线 · ${nodes}${p.row.online_ips ? ` (${p.row.online_ips}IP)` : ''}`} />;
        }
        return <Chip size="small" variant="outlined" color="default" label="○ 离线" />;
      },
    },
    { field: 'comment', headerName: '备注', flex: 1, minWidth: 110 },
    {
      field: 'actions', headerName: '操作', width: 190, sortable: false, filterable: false,
      renderCell: (p) => (
        <Stack direction="row" spacing={0.5}>
          <Tooltip title="二维码（扫码连接）">
            <span><IconButton size="small" color="primary" onClick={() => setQrUser(p.row)}
              disabled={!(p.row.sub_url || p.row.subscription)}><QrCode2RoundedIcon fontSize="small" /></IconButton></span>
          </Tooltip>
          <Tooltip title="复制订阅链接">
            <span><IconButton size="small" onClick={() => copy(p.row.sub_url || p.row.subscription)}
              disabled={!(p.row.sub_url || p.row.subscription)}><ContentCopyRoundedIcon fontSize="small" /></IconButton></span>
          </Tooltip>
          <Tooltip title={p.row.enable ? '停用' : '启用'}>
            <IconButton size="small" disabled={!canToggle || update.isPending} onClick={() => toggle(p.row)}>
              {p.row.enable ? <BlockRoundedIcon fontSize="small" /> : <CheckCircleRoundedIcon fontSize="small" color="success" />}
            </IconButton>
          </Tooltip>
          <Tooltip title="删除">
            <IconButton size="small" color="error" disabled={!canWrite || del.isPending} onClick={() => remove(p.row)}>
              <DeleteRoundedIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Stack>
      ),
    },
  ];

  return (
    <Box>
      <Stack direction="row" sx={{ justifyContent: 'space-between', alignItems: 'center', mb: 2, flexWrap: 'wrap', gap: 1 }}>
        <TextField label="搜索用户、角色或备注" size="small" type="search" sx={{ width: { xs: '100%', sm: 300 } }}
          value={query} onChange={e => setQuery(e.target.value)} />
        <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap' }}>
          <Button variant="outlined" startIcon={<AssignmentIndRoundedIcon />}
                  disabled={!canWrite} onClick={() => setBulkOpen(true)}>
            批量登记归属
          </Button>
          <Button variant="contained" startIcon={<PersonAddRoundedIcon />} disabled={!canWrite} onClick={() => setOpen(true)}>
            新增用户
          </Button>
        </Stack>
      </Stack>
      {isError && <Alert severity="error" sx={{ mb: 2 }}>读取用户列表失败，请稍后重试。</Alert>}
      <BulkRegister open={bulkOpen} onClose={() => setBulkOpen(false)} users={data ?? []} />
      <Card>
        <DataGrid
          rows={(data ?? []).filter(u => [u.name, u.role, u.comment].some(v =>
            (v ?? '').toLowerCase().includes(query.trim().toLowerCase()))).map((u) => ({ id: u.uuid, ...u }))}
          columns={cols}
          localeText={{ noRowsLabel: query.trim() ? '没有匹配的用户' : '暂无用户', columnMenuLabel: '列菜单' }}
          loading={isLoading}
          autoHeight
          pageSizeOptions={[10, 25, 50]}
          initialState={{ pagination: { paginationModel: { pageSize: 10 } } }}
          sx={{ border: 0, '& .MuiDataGrid-columnHeaders': { background: 'rgba(255,255,255,.03)' } }}
        />
      </Card>

      <Dialog open={open} onClose={() => setOpen(false)} fullWidth maxWidth="sm">
        <DialogTitle>新增用户</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField label="用户名 / 成员代号" fullWidth autoFocus
              value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="如 alice-laptop（留空自动生成）" />
            <TextField label="角色" select fullWidth
              value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}
              helperText="可用节点取决于当前配额和节点白名单。">
              <MenuItem value="business">业务 / 新用户</MenuItem>
              <MenuItem value="dev">开发</MenuItem>
            </TextField>
            <TextField label="备注（可选）" fullWidth
              value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} />
            <Stack direction="row" spacing={2}>
              <TextField label="流量限额 GB（0=不限）" type="number" fullWidth
                value={form.usage_limit_GB} onChange={(e) => setForm({ ...form, usage_limit_GB: e.target.value })} />
              <TextField label="有效天数（空=不限）" type="number" fullWidth
                value={form.package_days} onChange={(e) => setForm({ ...form, package_days: e.target.value })} />
            </Stack>
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setOpen(false)}>取消</Button>
          <Button variant="contained" onClick={submit} disabled={!canWrite || create.isPending}>
            {create.isPending ? '创建中…' : '创建'}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={!!qrUser} onClose={() => setQrUser(null)} maxWidth="xs" fullWidth>
        <DialogTitle>扫码连接 · {qrUser?.name}</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ alignItems: 'center', py: 1 }}>
            {qrImg
              ? <Box component="img" src={qrImg} alt="订阅二维码"
                  sx={{ width: 280, height: 280, borderRadius: 2, background: '#fff', p: 1 }} />
              : <Typography color="text.secondary">生成中…</Typography>}
            <Alert severity="info" sx={{ width: '100%' }}>
              Windows 用 <b>v2rayN</b> 复制订阅链接导入；macOS / iOS / Android 可用 V2RayTUN 扫码或剪贴板导入。
            </Alert>
            <TextField fullWidth size="small" label="订阅链接" value={qrUser?.sub_url || qrUser?.subscription || ''}
              slotProps={{ input: { readOnly: true } }} />
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => copy(qrUser?.sub_url || qrUser?.subscription)}>复制链接</Button>
          <Button variant="contained" onClick={() => setQrUser(null)}>关闭</Button>
        </DialogActions>
      </Dialog>

      <Snackbar open={!!toast} autoHideDuration={3000} onClose={() => setToast(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}>
        {toast ? <Alert severity={toast.sev} onClose={() => setToast(null)}>{toast.msg}</Alert> : undefined}
      </Snackbar>
    </Box>
  );
}

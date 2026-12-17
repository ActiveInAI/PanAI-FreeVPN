import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Box, Drawer, AppBar, Toolbar, List, ListItemButton, ListItemIcon, ListItemText,
  Typography, IconButton, Avatar, Tooltip, Divider, Chip, Snackbar, Alert,
} from '@mui/material';
import MenuRoundedIcon from '@mui/icons-material/MenuRounded';
import DashboardRoundedIcon from '@mui/icons-material/DashboardRounded';
import PeopleRoundedIcon from '@mui/icons-material/PeopleRounded';
import AdminPanelSettingsRoundedIcon from '@mui/icons-material/AdminPanelSettingsRounded';
import RouterRoundedIcon from '@mui/icons-material/RouterRounded';
import SettingsRoundedIcon from '@mui/icons-material/SettingsRounded';
import LogoutRoundedIcon from '@mui/icons-material/LogoutRounded';
import DevicesRoundedIcon from '@mui/icons-material/DevicesRounded';
import SecurityRoundedIcon from '@mui/icons-material/SecurityRounded';
import QrCode2RoundedIcon from '@mui/icons-material/QrCode2Rounded';
import TimelineRoundedIcon from '@mui/icons-material/TimelineRounded';
import SpeedRoundedIcon from '@mui/icons-material/SpeedRounded';
import MemoryRoundedIcon from '@mui/icons-material/MemoryRounded';
import { ListSubheader } from '@mui/material';
import { BrandWordmark } from './Brand';
import { DailyReport } from './DailyReport';
import { clearConfig } from '../lib/config';
import { useMe, usePanelInfo, useNodeTraffic } from '../lib/api';

// 节点低流量告警:任一节点剩余 ≤ 阈值(默认 100GB)时,顶部弹窗提示切换下一节点
function TrafficAlert() {
  const { data } = useNodeTraffic();
  const [dismissed, setDismissed] = useState<string[]>([]);
  const low = (data?.nodes ?? []).filter((n) => n.low && !dismissed.includes(n.code));
  if (!low.length) return null;
  const msg = low.map((n) =>
    `节点 ${n.code} 剩余流量仅 ${n.remaining_gb}GB(<${n.threshold_gb}GB),建议把默认切到下一节点`
  ).join('；');
  return (
    <Snackbar open anchorOrigin={{ vertical: 'top', horizontal: 'center' }}>
      <Alert severity="warning" variant="filled" sx={{ maxWidth: 560 }}
        onClose={() => setDismissed([...dismissed, ...low.map((n) => n.code)])}>
        ⚠️ {msg}
      </Alert>
    </Snackbar>
  );
}

const WIDTH = 232;

// 导航按职责分组:运营(日常处置)/ 安全(审计与止损)/ 基础设施 / 系统。
// 分组是为了让值班的人一眼知道去哪一屏,而不是把功能堆在一张长列表里。
const groups: { title: string; items: { to: string; label: string; icon: React.ReactNode }[] }[] = [
  {
    title: '运营',
    items: [
      { to: '/', label: '仪表板', icon: <DashboardRoundedIcon /> },
      { to: '/devices', label: '设备与连接', icon: <DevicesRoundedIcon /> },
      { to: '/users', label: '用户管理', icon: <PeopleRoundedIcon /> },
      { to: '/subs', label: '订阅治理', icon: <QrCode2RoundedIcon /> },
    ],
  },
  {
    title: '安全',
    items: [
      { to: '/audit', label: '安全审计', icon: <SecurityRoundedIcon /> },
    ],
  },
  {
    title: '基础设施',
    items: [
      { to: '/nodes', label: '节点 / 加密', icon: <RouterRoundedIcon /> },
      { to: '/quality', label: '网络质量', icon: <TimelineRoundedIcon /> },
      { to: '/quota', label: '每节点配额', icon: <SpeedRoundedIcon /> },
      { to: '/kernel', label: '内核 / 协议', icon: <MemoryRoundedIcon /> },
    ],
  },
  {
    title: '系统',
    items: [
      { to: '/admins', label: '管理员', icon: <AdminPanelSettingsRoundedIcon /> },
      { to: '/settings', label: '设置', icon: <SettingsRoundedIcon /> },
    ],
  },
];
const nav = groups.flatMap((g) => g.items);

export default function Layout({ children }: { children: React.ReactNode }) {
  const loc = useLocation();
  const nav2 = useNavigate();
  const me = useMe();
  const info = usePanelInfo();
  const apiFailed = me.isError || info.isError;
  const apiReady = !apiFailed && !!me.data && !!info.data?.version;
  const reportOnly = me.data?.mode === 'report_reader';
  const [mobileOpen, setMobileOpen] = useState(false);

  const drawer = (
    <Box sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      <Box sx={{ p: 2, pb: 1.5 }}>
        <BrandWordmark />
      </Box>
      <Divider sx={{ mb: 1 }} />
      <List sx={{ px: 1.25, flex: 1 }}>
        {(reportOnly ? [{ title: '报表', items: [{ ...nav[0], label: '流量趋势' }] }] : groups).map((g) => [
          <ListSubheader key={`h-${g.title}`} disableSticky
            sx={{ bgcolor: 'transparent', color: 'text.secondary', fontSize: '.68rem',
                  letterSpacing: '.16em', lineHeight: 2.4, px: 1.5, mt: 1 }}>
            {g.title.toUpperCase()}
          </ListSubheader>,
          ...g.items.map((n) => {
          const active = n.to === '/' ? loc.pathname === '/' : loc.pathname.startsWith(n.to);
          return (
            <ListItemButton
              key={n.to}
              component={Link}
              to={n.to}
              selected={active} aria-current={active ? 'page' : undefined}
              onClick={() => setMobileOpen(false)}
              sx={{
                borderRadius: 1, mb: 0.25, py: 0.65,
                color: active ? '#1a1205' : 'text.secondary',
                '&.Mui-selected, &.Mui-selected:hover': {
                  background: 'rgba(244,197,66,.12)',
                  color: 'primary.main', fontWeight: 700,
                  boxShadow: 'inset 3px 0 #f4c542',
                },
                '&:hover': { background: 'rgba(244,197,66,.10)', color: '#fff' },
              }}
            >
              <ListItemIcon sx={{ minWidth: 34, color: active ? 'primary.main' : 'text.secondary', '& svg': { fontSize: 21 } }}>
                {n.icon}
              </ListItemIcon>
              <ListItemText slotProps={{ primary: { sx: { fontSize: 15, fontWeight: active ? 700 : 500 } } }} primary={n.label} />
            </ListItemButton>
          );
          }),
        ])}
      </List>
      <Box sx={{ p: 2 }}>
        <Chip size="small" label={`面板 API v${info.data?.version ?? '—'}`}
          sx={{ width: '100%', justifyContent: 'flex-start', bgcolor: 'rgba(255,255,255,.05)' }} />
      </Box>
    </Box>
  );

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      {me.isSuccess && !reportOnly && <TrafficAlert />}
      <AppBar position="fixed" sx={{ width: { md: `calc(100% - ${WIDTH}px)` }, ml: { md: `${WIDTH}px` } }}>
        <Toolbar sx={{ gap: 1 }}>
          <IconButton aria-label="打开导航" color="inherit" edge="start" onClick={() => setMobileOpen(!mobileOpen)} sx={{ display: { md: 'none' } }}>
            <MenuRoundedIcon />
          </IconButton>
          <Typography component="h1" variant="h6" noWrap sx={{ flex: 1, fontSize: { xs: 16, sm: 19 } }}>
            {reportOnly ? '流量趋势' : nav.find((n) => (n.to === '/' ? loc.pathname === '/' : loc.pathname.startsWith(n.to)))?.label ?? 'Arch-GPT VPN'}
          </Typography>
          {me.isSuccess && me.data.can_write && me.data.manual_only &&
            <Tooltip describeChild title="可手动启停账号、封禁和解封来源。自动处置与部署已关闭。">
              <Chip size="small" tabIndex={0} color="primary" variant="outlined" label="受控管理" />
            </Tooltip>}
          <Chip size="small" color={apiFailed ? 'error' : apiReady ? 'success' : 'warning'}
            aria-label="面板连接状态" variant="outlined" label={apiFailed ? '● 连接异常' : apiReady ? '● 在线' : '● 正在连接'}
            sx={{ fontWeight: 600 }} />
          <Tooltip title={me.data?.name ?? 'Admin'}>
            <Avatar sx={{ display: { xs: 'none', sm: 'flex' }, bgcolor: 'primary.main', color: '#1a1205', width: 34, height: 34, fontWeight: 800 }}>
              {(me.data?.name ?? 'A').slice(0, 1).toUpperCase()}
            </Avatar>
          </Tooltip>
          <Tooltip title="退出/切换面板">
            <IconButton color="inherit" onClick={() => { clearConfig(); nav2('/login'); location.reload(); }}>
              <LogoutRoundedIcon />
            </IconButton>
          </Tooltip>
        </Toolbar>
      </AppBar>

      <Box component="nav" sx={{ width: { md: WIDTH }, flexShrink: { md: 0 } }}>
        <Drawer variant="temporary" open={mobileOpen} onClose={() => setMobileOpen(false)}
          ModalProps={{ keepMounted: true }}
          sx={{ display: { xs: 'block', md: 'none' }, '& .MuiDrawer-paper': { width: WIDTH } }}>
          {drawer}
        </Drawer>
        <Drawer variant="permanent" open
          sx={{ display: { xs: 'none', md: 'block' }, '& .MuiDrawer-paper': { width: WIDTH, boxSizing: 'border-box' } }}>
          {drawer}
        </Drawer>
      </Box>

      <Box component="main" sx={{ minWidth: 0, flexGrow: 1, width: { md: `calc(100% - ${WIDTH}px)` } }}>
        <Toolbar />
        <Box sx={{ p: { xs: 1.5, sm: 2, lg: 3 }, maxWidth: 1920, mx: 'auto' }}>
          {(!me.isSuccess || me.data.can_write !== true) && (
            <Alert severity={me.isError ? 'error' : 'info'} sx={{ mb: 2 }}>
              {me.isError ? '无法核验写入权限，已暂停操作' :
                me.data?.write_block === 'protected' ? '只读保护已开启。可以查看数据，账号与网络处置已暂停。' :
                me.data?.write_block === 'role' ? '当前管理员只有查看权限。' :
                me.isPending ? '正在核验写入权限…' : '服务端未确认写入权限，当前只读。'}
            </Alert>
          )}
          {me.isSuccess && (reportOnly ? <DailyReport /> : children)}
        </Box>
      </Box>
    </Box>
  );
}

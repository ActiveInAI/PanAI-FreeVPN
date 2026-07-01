import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Box, Drawer, AppBar, Toolbar, List, ListItemButton, ListItemIcon, ListItemText,
  Typography, IconButton, Avatar, Tooltip, Divider, Chip, Snackbar, Alert,
} from '@mui/material';
import DashboardRoundedIcon from '@mui/icons-material/DashboardRounded';
import PeopleRoundedIcon from '@mui/icons-material/PeopleRounded';
import AdminPanelSettingsRoundedIcon from '@mui/icons-material/AdminPanelSettingsRounded';
import RouterRoundedIcon from '@mui/icons-material/RouterRounded';
import SettingsRoundedIcon from '@mui/icons-material/SettingsRounded';
import LogoutRoundedIcon from '@mui/icons-material/LogoutRounded';
import { BrandWordmark } from './Brand';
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

const WIDTH = 256;
const nav = [
  { to: '/', label: '仪表板', icon: <DashboardRoundedIcon /> },
  { to: '/users', label: '用户管理', icon: <PeopleRoundedIcon /> },
  { to: '/admins', label: '管理员', icon: <AdminPanelSettingsRoundedIcon /> },
  { to: '/nodes', label: '节点 / 加密', icon: <RouterRoundedIcon /> },
  { to: '/settings', label: '设置', icon: <SettingsRoundedIcon /> },
];

export default function Layout({ children }: { children: React.ReactNode }) {
  const loc = useLocation();
  const nav2 = useNavigate();
  const me = useMe();
  const info = usePanelInfo();
  const [mobileOpen, setMobileOpen] = useState(false);

  const drawer = (
    <Box sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      <Box sx={{ p: 2, pb: 1.5 }}>
        <BrandWordmark />
      </Box>
      <Divider sx={{ mb: 1 }} />
      <List sx={{ px: 1.5, flex: 1 }}>
        {nav.map((n) => {
          const active = n.to === '/' ? loc.pathname === '/' : loc.pathname.startsWith(n.to);
          return (
            <ListItemButton
              key={n.to}
              component={Link}
              to={n.to}
              selected={active}
              onClick={() => setMobileOpen(false)}
              sx={{
                borderRadius: 3, mb: 0.5, py: 1.1,
                color: active ? '#1a1205' : 'text.secondary',
                '&.Mui-selected, &.Mui-selected:hover': {
                  background: 'linear-gradient(135deg,#f4c542,#ffb347)',
                  color: '#1a1205', fontWeight: 700,
                  boxShadow: '0 6px 18px rgba(244,197,66,.35)',
                },
                '&:hover': { background: 'rgba(244,197,66,.10)', color: '#fff' },
              }}
            >
              <ListItemIcon sx={{ minWidth: 38, color: active ? '#1a1205' : 'primary.main' }}>
                {n.icon}
              </ListItemIcon>
              <ListItemText slotProps={{ primary: { sx: { fontWeight: active ? 700 : 500 } } }} primary={n.label} />
            </ListItemButton>
          );
        })}
      </List>
      <Box sx={{ p: 2 }}>
        <Chip size="small" label={`Arch-GPT-VPN core v${info.data?.version ?? '—'}`}
          sx={{ width: '100%', justifyContent: 'flex-start', bgcolor: 'rgba(255,255,255,.05)' }} />
      </Box>
    </Box>
  );

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      <TrafficAlert />
      <AppBar position="fixed" sx={{ width: { md: `calc(100% - ${WIDTH}px)` }, ml: { md: `${WIDTH}px` } }}>
        <Toolbar sx={{ gap: 1 }}>
          <IconButton color="inherit" edge="start" onClick={() => setMobileOpen(!mobileOpen)} sx={{ display: { md: 'none' } }}>
            <RouterRoundedIcon />
          </IconButton>
          <Typography variant="h6" sx={{ flex: 1 }}>
            {nav.find((n) => (n.to === '/' ? loc.pathname === '/' : loc.pathname.startsWith(n.to)))?.label ?? 'Arch-GPT-VPN'}
          </Typography>
          <Chip size="small" color="success" variant="outlined" label="● 在线" sx={{ fontWeight: 600 }} />
          <Tooltip title={me.data?.name ?? 'Admin'}>
            <Avatar sx={{ bgcolor: 'primary.main', color: '#1a1205', width: 34, height: 34, fontWeight: 800 }}>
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

      <Box component="main" sx={{ flexGrow: 1, width: { md: `calc(100% - ${WIDTH}px)` } }}>
        <Toolbar />
        <Box sx={{ p: { xs: 2, md: 3 } }}>{children}</Box>
      </Box>
    </Box>
  );
}

import { lazy, Suspense } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { LinearProgress } from '@mui/material';
import Layout from './components/Layout';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
// 用户管理是唯一用到 MUI X DataGrid 的页面,而 DataGrid 单独就有 734KB。
// 懒加载把它移出首屏 —— 打开仪表板/设备与连接的人不必先下载一个
// 自己用不到的表格库。其余页面不拆:面板是运维时打开的工具,
// 进来就要点好几个页面,处处懒加载只会把一次等待拆成好几次。
const Users = lazy(() => import('./pages/Users'));
import Devices from './pages/Devices';
import Subscriptions from './pages/Subscriptions';
import Audit from './pages/Audit';
import NodeQuota from './pages/NodeQuota';
import Kernel from './pages/Kernel';
import NetworkQuality from './pages/NetworkQuality';
import { Admins, Nodes, Settings } from './pages/Misc';
import { useQuery } from '@tanstack/react-query';
import { verifyKey } from './lib/api';

function Protected({ children }: { children: React.ReactNode }) {
  const auth = useQuery({ queryKey: ['session'], queryFn: verifyKey, staleTime: 30000 });
  if (auth.isPending) return <LinearProgress />;
  if (!auth.data) return <Navigate to="/login" replace />;
  return <Layout>{children}</Layout>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<Protected><Dashboard /></Protected>} />
      <Route path="/users" element={<Protected>
        <Suspense fallback={<LinearProgress />}><Users /></Suspense>
      </Protected>} />
      <Route path="/devices" element={<Protected><Devices /></Protected>} />
      <Route path="/subs" element={<Protected><Subscriptions /></Protected>} />
      <Route path="/audit" element={<Protected><Audit /></Protected>} />
      <Route path="/quality" element={<Protected><NetworkQuality /></Protected>} />
      <Route path="/kernel" element={<Protected><Kernel /></Protected>} />
      <Route path="/quota" element={<Protected><NodeQuota /></Protected>} />
      <Route path="/admins" element={<Protected><Admins /></Protected>} />
      <Route path="/nodes" element={<Protected><Nodes /></Protected>} />
      <Route path="/settings" element={<Protected><Settings /></Protected>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

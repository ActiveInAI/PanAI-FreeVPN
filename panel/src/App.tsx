import { Routes, Route, Navigate } from 'react-router-dom';
import Layout from './components/Layout';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Users from './pages/Users';
import Devices from './pages/Devices';
import Subscriptions from './pages/Subscriptions';
import Audit from './pages/Audit';
import NodeQuota from './pages/NodeQuota';
import Kernel from './pages/Kernel';
import { Admins, Nodes, Settings } from './pages/Misc';
import { loadConfig } from './lib/config';

function Protected({ children }: { children: React.ReactNode }) {
  if (!loadConfig()) return <Navigate to="/login" replace />;
  return <Layout>{children}</Layout>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<Protected><Dashboard /></Protected>} />
      <Route path="/users" element={<Protected><Users /></Protected>} />
      <Route path="/devices" element={<Protected><Devices /></Protected>} />
      <Route path="/subs" element={<Protected><Subscriptions /></Protected>} />
      <Route path="/audit" element={<Protected><Audit /></Protected>} />
      <Route path="/kernel" element={<Protected><Kernel /></Protected>} />
      <Route path="/quota" element={<Protected><NodeQuota /></Protected>} />
      <Route path="/admins" element={<Protected><Admins /></Protected>} />
      <Route path="/nodes" element={<Protected><Nodes /></Protected>} />
      <Route path="/settings" element={<Protected><Settings /></Protected>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

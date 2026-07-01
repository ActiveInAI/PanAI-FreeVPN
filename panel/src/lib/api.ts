import axios from 'axios';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { loadConfig, clearConfig } from './config';

function client() {
  const cfg = loadConfig();
  const c = axios.create({
    baseURL: cfg?.apiBase ?? '',
    headers: {
      'Hiddify-API-Key': cfg?.apiKey ?? '',
      Accept: 'application/json',
    },
    timeout: 15000,
  });
  // 认证失败(密钥错/过期)立即清登录并跳回登录页,避免"静默空列表"的迷惑
  c.interceptors.response.use(
    (r) => r,
    (err) => {
      if (err?.response?.status === 401) {
        clearConfig();
        if (!location.hash.includes('/login')) {
          location.hash = '#/login';
          location.reload();
        }
      }
      return Promise.reject(err);
    },
  );
  return c;
}

// ---- Types (subset of Hiddify v2, fields we use) ----
export interface ApiUser {
  uuid: string;
  name: string;
  comment?: string;
  current_usage_GB?: number;
  usage_limit_GB?: number;
  package_days?: number;
  remaining_days?: number;
  last_online?: string | null;
  enable?: boolean;
  is_active?: boolean;
  mode?: string;
  added_by_uuid?: string;
  subscription?: string;
  sub_url?: string;
  role?: string;
  online_nodes?: string[];
  online_ips?: number;
}

export interface AdminUser {
  uuid?: string;
  name: string;
  mode?: string;
  comment?: string;
  max_users?: number;
  max_active_users?: number;
  can_add_admin?: boolean;
  lang?: string;
}

export interface ServerStatus {
  stats?: {
    system?: {
      bytes_recv?: number;
      bytes_sent?: number;
      bytes_recv_cumulative?: number;
      bytes_sent_cumulative?: number;
      cpu_percent?: number;
      ram_used?: number;
      ram_total?: number;
      total_connections?: number;
      total_unique_ips?: number;
    };
    top5?: unknown;
  };
  usage_history?: unknown;
}

// ---- Hooks ----
export function useMe() {
  return useQuery({
    queryKey: ['me'],
    queryFn: async () => (await client().get('/admin/me/')).data as AdminUser,
  });
}

export function useUsers() {
  return useQuery({
    queryKey: ['users'],
    queryFn: async () => (await client().get('/admin/user/')).data as ApiUser[],
    refetchInterval: 30000,
  });
}

export function useAdmins() {
  return useQuery({
    queryKey: ['admins'],
    queryFn: async () => (await client().get('/admin/admin_user/')).data as AdminUser[],
  });
}

export function useServerStatus() {
  return useQuery({
    queryKey: ['server_status'],
    queryFn: async () => (await client().get('/admin/server_status/')).data as ServerStatus,
    refetchInterval: 5000,
  });
}

export function usePanelInfo() {
  return useQuery({
    queryKey: ['panel_info'],
    queryFn: async () => (await client().get('/panel/info/')).data as { version: string },
  });
}

export interface NodeTraffic {
  code: string; label: string; address: string;
  remaining_gb: number | null; used_gb: number | null; quota_gb: number | null;
  low: boolean; threshold_gb: number; error?: string;
}

export function useNodeTraffic() {
  return useQuery({
    queryKey: ['node_traffic'],
    queryFn: async () => (await client().get('/nodes/traffic/')).data as
      { nodes: NodeTraffic[]; roles: Record<string, string[]> },
    refetchInterval: 300000, // 5 分钟
  });
}

export function useCreateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (u: Partial<ApiUser>) => (await client().post('/admin/user/', u)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useUpdateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (u: Partial<ApiUser> & { uuid: string }) =>
      (await client().patch(`/admin/user/${u.uuid}/`, u)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useDeleteUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (uuid: string) => (await client().delete(`/admin/user/${uuid}/`)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

// ---- 自动部署（远程开节点）----
// 契约：前端把表单 POST 到同源 /deploy/kiwivm（面板反代到自研后端 9009，
// 由后端跑 deploy-remote.py：KiwiVM 重装 → SSH 推 deploy-reality-node.sh → 抓 vless://）。
// 注意：真正的 SSH 出站只能在后端执行；本仓只提供前端 + 契约，后端 handler 需在 9009 侧实现。
export interface DeployRequest {
  node_code: string;
  label: string;
  country: string;
  sni: string;
  port: number;
  veid: string;
  api_key: string;
  register?: boolean;
}

export interface DeployJob {
  job_id: string;
  status: 'queued' | 'running' | 'done';
}

// 任务终态（status==='done' 时带这些字段）
export interface DeployStatus {
  status: 'queued' | 'running' | 'done';
  ok?: boolean;
  vless?: string;
  log?: string;
  error?: string;
}

function deployClient() {
  const cfg = loadConfig();
  return axios.create({
    baseURL: window.location.origin, // 同源；反代 /deploy → 后端 9009
    headers: { 'Hiddify-API-Key': cfg?.apiKey ?? '', Accept: 'application/json' },
    timeout: 20_000, // 异步：POST 立即返 job_id，无需长连接
  });
}

// 发起部署：POST 立即入队，返回 job_id（202）。
export function useStartDeploy() {
  return useMutation({
    mutationFn: async (req: DeployRequest) =>
      (await deployClient().post('/deploy/kiwivm', req)).data as DeployJob,
  });
}

// 轮询任务状态：传入 job_id 后每 4s 拉一次，done 即停。
export function useDeployStatus(jobId: string | null) {
  const qc = useQueryClient();
  return useQuery({
    queryKey: ['deploy-status', jobId],
    enabled: !!jobId,
    queryFn: async () => {
      const data = (await deployClient().get(`/deploy/status/${jobId}`)).data as DeployStatus;
      if (data.status === 'done' && data.ok) qc.invalidateQueries({ queryKey: ['nodes'] });
      return data;
    },
    refetchInterval: (q) => (q.state.data?.status === 'done' ? false : 4000),
  });
}

export async function pingApi(): Promise<boolean> {
  try {
    await client().get('/panel/info/');
    return true;
  } catch {
    return false;
  }
}

// 校验管理员密钥:命中需鉴权的端点,key 错会 401 -> false。登录用这个,而不是无鉴权的 pingApi。
export async function verifyKey(): Promise<boolean> {
  try {
    await client().get('/admin/me/');
    return true;
  } catch {
    return false;
  }
}

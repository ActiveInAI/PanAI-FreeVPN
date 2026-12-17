import axios, { type AxiosInstance } from 'axios';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { apiBase, panelHeaders } from './config';

function guardWrites(c: AxiosInstance) {
  c.interceptors.request.use(async request => {
    if (!['get', 'head', 'options'].includes(request.method?.toLowerCase() ?? 'get')) {
      const { data } = await client().get<AdminUser>('/admin/me/');
      if (data.can_write !== true) throw new Error('当前面板为只读，操作未提交');
      if (data.manual_only) request.timeout = 120000;
    }
    return request;
  });
  return c;
}

function client(): AxiosInstance {
  const c = axios.create({
    baseURL: apiBase,
    headers: {
      ...panelHeaders,
    },
    timeout: 15000,
  });
  // 认证失败(密钥错/过期)立即清登录并跳回登录页,避免"静默空列表"的迷惑
  c.interceptors.response.use(
    (r) => r,
    (err) => {
      if (err?.response?.status === 401) {
        if (!location.hash.includes('/login')) {
          location.hash = '#/login';
          location.reload();
        }
      }
      return Promise.reject(err);
    },
  );
  return guardWrites(c);
}

// ---- Types (subset of Hiddify v2, fields we use) ----
interface Quota {
  quota_kind?: 'limited' | 'account' | 'unlimited' | 'unknown';
  limit_gb?: number | null;
  total_gb?: number | null;
}

export function quotaLabel(q: Quota) {
  if (q.quota_kind === 'limited' && q.limit_gb && q.total_gb)
    return `${q.limit_gb} GB/节点 · 合计 ${q.total_gb} GB`;
  if (q.quota_kind === 'account' && q.total_gb) return `账号 ${q.total_gb} GB`;
  return q.quota_kind === 'unlimited' ? '不限量' : '待核实';
}

export interface ApiUser extends Quota {
  uuid: string;
  name: string;
  exclude_from_panel_statistics?: boolean;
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
  owner?: string;
  device?: string;
  kind?: 'device' | 'shared';
  max_ips?: number;
  online_nodes?: string[];
  online_ips?: number;
  sub_urls?: { links?: string; xray_config?: string };
}

export interface AdminUser {
  manage_readers?: boolean;
  manual_only?: boolean;
  can_write?: boolean;
  write_block?: 'protected' | 'role' | null;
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
    refetchInterval: 15000,
    refetchOnWindowFocus: 'always',
  });
}

export function useCanWrite(scope: 'full' | 'account' | 'block' = 'full') {
  const me = useMe();
  return me.isSuccess && me.data.can_write === true && (scope !== 'full' || !me.data.manual_only);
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

export type DailyTraffic = { date: string; up: number; down: number };

export function useDailyReport() {
  return useQuery({
    queryKey: ['traffic_daily'],
    queryFn: async () => {
      const { data } = await client().get<{ daily: DailyTraffic[] }>('/admin/traffic_daily/');
      if (!Array.isArray(data.daily) || data.daily.some(r =>
        !/^\d{4}-\d{2}-\d{2}$/.test(r.date) || ![r.up, r.down].every(n => Number.isFinite(n) && n >= 0))) {
        throw new Error('流量汇总格式异常');
      }
      return data;
    },
    refetchInterval: 300000,
  });
}

export function useReportAccess() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: { id: string } | { name: string; digest: string }) =>
      'id' in body ? client().delete('/admin/report_readers/' + encodeURIComponent(body.id) + '/') :
        client().post('/admin/report_readers/', body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admins'] }),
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
    refetchInterval: 10000,
  });
}

export interface NodeTraffic {
  code: string; label: string; address: string;
  remaining_gb: number | null; used_gb: number | null; quota_gb: number | null;
  cycle_start?: string; next_cycle?: string;
  rx_gb?: number; tx_gb?: number;
  low: boolean; threshold_gb: number; error?: string;
  /** 供应商:kiwivm=搬瓦工(有厂商 API) / kuroit=客户接口或节点估算 / other */
  provider?: string;
  /** 用量来源:kiwivm/kuroit=厂商 API / vnstat=节点自计量 / none=无数据 */
  source?: string;
  api_status?: string;
  quota_source?: 'kuroit' | 'plan';
  vless_encryption?: boolean;
  transport_security?: string;
}

export function useNodeTraffic() {
  return useQuery({
    queryKey: ['node_traffic'],
    queryFn: async () => (await client().get('/nodes/traffic/', { timeout: 45000 })).data as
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

// ---- 批量登记归属人与设备 ----
// 后端只写 owner / device 两个字段,名册里找不到的编号原样回报而不是静默跳过 ——
// 粘进来的表格错一个编号是常事,悄悄跳过会让人以为全部成功。
export interface BulkRow { name?: string; uuid?: string; owner?: string; device?: string }
export interface BulkResult {
  updated: string[];
  not_found: string[];
  total: number;
  changed: number;
}

export function useBulkRegister() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (rows: BulkRow[]) =>
      (await client().post('/admin/bulk_register/', { rows }, { timeout: 60000 }))
        .data as BulkResult,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['users'] });
      qc.invalidateQueries({ queryKey: ['connections'] });
    },
  });
}

// ---- 自动部署（远程开节点）----
// 契约：前端把表单 POST 到同源 /deploy/kiwivm（面板反代到自研后端 9009，
// 由后端跑 deploy-remote.py：KiwiVM 重装 → SSH 推 deploy-reality-node.sh → 抓 vless://）。
// 注意：真正的 SSH 出站只能在后端执行；本仓只提供前端 + 契约，后端 handler 需在 9009 侧实现。
export interface DeployRequest {
  /** kiwivm=搬瓦工(有厂商 API,面板可触发重装) / kuroit=当前驱动通过 SSH 部署已重装主机 */
  provider?: 'kiwivm' | 'kuroit';
  node_code: string;
  label: string;
  country: string;
  sni: string;
  port: number;
  veid: string;
  api_key: string;
  /** 以下三项仅 kuroit 用:SSH 部署参数由操作者提供，流量使用独立的只读接口 */
  ip?: string;
  ssh_port?: number;
  root_password?: string;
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
  return guardWrites(axios.create({
    baseURL: window.location.origin, // 同源；反代 /deploy → 后端 9009
    headers: panelHeaders,
    timeout: 20_000, // 异步：POST 立即返 job_id，无需长连接
  }));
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

// ============================================================================
// 运维:设备与连接 / 安全审计 / 订阅治理
// ============================================================================

// 连接画像要 SSH 四个节点采集,实测约 19s,远超默认 15s 超时 —— 单独放宽。
function slowClient() {
  return axios.create({
    baseURL: apiBase,
    headers: panelHeaders,
    timeout: 90_000,
  });
}

export interface ConnClient {
  ua: string; app: string; os: string; version?: string;
  kind: string; first: number; last: number; count: number; ips: string[];
}

export interface ConnIp {
  ip: string; node?: string; first?: number; last?: number; count?: number;
  nodes?: string[]; src?: string[]; online?: boolean; blocked?: boolean;
  own_node?: boolean;
  traffic?: { up?: number; down?: number } | null;
  client?: { app?: string; os?: string; version?: string } | null;
  geo?: {
    cc?: string; country?: string; city?: string; as?: string;
    /** IPtoASN 的机构名**原串**,带公司注册地址(AS4134 = "…No.31,Jin-rong Street")。
     *  那是登记地,不是 IP 所在地 —— 界面一律用 isp_short,不要显示这个。 */
    isp?: string;
    /** 清洗过的运营商名,供界面显示。 */
    isp_short?: string;
    // IP 反查得到的坐标。精度由 geo_precision 决定:city ±5~50km、
    // province ±100~300km、none 无坐标。**不是卫星定位**,别按米级用。
    lat?: number | null; lon?: number | null;
    geo_precision?: 'city' | 'province' | 'none';
    coord_note?: string; net_label?: string; confidence?: string;
    net_type?: string;
  } | null;
}

export interface ConnUser {
  uuid: string; name: string; role?: string; comment?: string;
  owner?: string; device?: string; kind?: string;
  online: boolean; online_count: number; online_nodes: string[];
  enable: boolean; max_ips: number;
  current: ConnIp[]; history: ConnIp[]; clients: ConnClient[];
  ip_total: number; device_count: number;
  /** 设备自报的真实坐标(GNSS 签到)。与 geo 是两个来源,不可互相顶替:
   *  geo 是 IP 反查(城市级),这个是设备自己报的(可到 ±10m)。
   *  source 由 accuracy_m 反推,不是由入口反推 —— 台式机走 WiFi 定位
   *  一样会走这条链路,那时 source 是 'wifi' 而不是 'gnss'。
   *  self_reported 恒为 true:该值不可验证,界面必须标出来。 */
  loc_fix?: {
    lat: number; lon: number; accuracy_m: number;
    /** 已入库的坐标必然是 gnss —— 后端 ACCEPT_MAX_M 把 >50m 的全挡在门外。
     *  这个联合类型保留 wifi/coarse 只是为了门槛日后调整时不必改类型。 */
    source: 'gnss' | 'wifi' | 'coarse';
    ts: number; self_reported: boolean; ua?: string;
  } | null;
  /** 未达标的尝试。**它和 loc_fix 都为空,才是"客户从没点过"。**
   *  只看 loc_fix 会把"点了但只到 ±800m"和"完全没动作"显示成同一个样子,
   *  而前者要教他改授权档位、后者要催。 */
  loc_attempt?: {
    count: number; best_accuracy_m: number; last_accuracy_m: number; last_ts: number;
    /** approximate=只授了「大致位置」(改设置);no_gnss=没用卫星(换手机);
     *  converging=在收敛(去室外再等) */
    reason: 'approximate' | 'no_gnss' | 'converging';
    ua?: string;
  } | null;
}

export interface ConnectionsView {
  generated: number;
  users: ConnUser[];
  blocks: Record<string, { reason?: string; ts?: number; uuid?: string }>;
  alerts: unknown[];
  // 后端如实标注的采集边界(MAC/设备型号等物理上取不到的项)
  unavailable?: Record<string, string>;
}

export function useConnections() {
  return useQuery({
    queryKey: ['connections'],
    queryFn: async () => (await slowClient().get('/admin/connections/')).data as ConnectionsView,
    refetchInterval: 60_000,
  });
}

/** 一键下线:断开该账号当前全部连接(不改启用状态)。 */
export function useKick() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (uuid: string) => (await client().post(`/admin/kick/${uuid}/`)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['connections'] }),
  });
}

/** 签发一条一次性定位链接(默认 15 分钟有效,用过即失效)。
 *  把返回的 url 发给本人,他打开并授权后面板才会有 ±10m 的真实坐标。
 *  **不复用 subid** —— 那是长期订阅凭据,泄漏即账号泄漏。 */
export function useLocInvite() {
  return useMutation({
    mutationFn: async (uuid: string) =>
      (await client().post(`/admin/loc_invite/${uuid}/`)).data as
        { uuid: string; token: string; url: string | null; expires: number; ttl: number },
  });
}

/** 删除某账号已上报的坐标(本人要求撤回时)。 */
export function useLocForget() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (uuid: string) => (await client().post(`/admin/loc_forget/${uuid}/`)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['connections'] }),
  });
}

/** 停用 / 恢复:enable=false 后该账号无法再建立连接。 */
export function useSetEnable() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { uuid: string; enable: boolean }) =>
      (await client().patch(`/admin/user/${v.uuid}/`, { enable: v.enable })).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['connections'] });
      qc.invalidateQueries({ queryKey: ['users'] });
    },
  });
}

export function useBlockIp() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { ip: string; reason?: string; uuid?: string }) =>
      (await client().post('/admin/block_ip/', v)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['connections'] }),
  });
}

export function useUnblockIp() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (ip: string) => (await client().post('/admin/unblock_ip/', { ip })).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['connections'] }),
  });
}

// ---- 订阅拉取审计 ----
export interface AuditEvent {
  ts: number; sub: string; uuid: string; user_name?: string;
  ip: string; cc?: string; city?: string; isp?: string; asn?: string;
  net_type?: string; net_label?: string;
  ua: string; app: string; os?: string; kind?: string;
  node?: string; status: number; fmt: string;
  blocked?: boolean;
  violations?: { level: string; text: string }[];
}

export function useSubAudit(limit = 300, uuid?: string) {
  return useQuery({
    queryKey: ['sub_audit', limit, uuid ?? ''],
    queryFn: async () => {
      const q = new URLSearchParams({ limit: String(limit) });
      if (uuid) q.set('uuid', uuid);
      return (await client().get(`/admin/sub_audit/?${q}`)).data as
        { events: AuditEvent[]; total: number; blocked_total: number };
    },
    refetchInterval: 60_000,
  });
}

// ---- 首用绑定画像 ----
export interface Binding {
  uuid: string; name?: string; owner?: string; first_ts?: number;
  countries: Record<string, number>;
  apps: Record<string, number>;
  violations: { ts: number; ip: string; cc?: string; app?: string;
                reasons: { level: string; text: string }[] }[];
  violation_count: number;
  worst: 'high' | 'medium' | null;
}

export function useSubBindings() {
  return useQuery({
    queryKey: ['sub_bindings'],
    queryFn: async () => (await client().get('/admin/sub_bindings/')).data as { bindings: Binding[] },
    refetchInterval: 60_000,
  });
}

/** 脱敏账号换发后通过授权的用户列表重新读取订阅。 */
export interface RotateResult {
  uuid: string; name?: string; subid?: string;
  urls?: { links?: string; xray_config?: string }; rotated_at: number;
  sync: { targets: number; old_revoked: boolean; failed_nodes: string[] };
}

export function useRotateSub() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (uuid: string) =>
      (await client().post(`/admin/rotate_sub/${uuid}/`)).data as RotateResult,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['users'] });
      qc.invalidateQueries({ queryKey: ['sub_audit'] });
      qc.invalidateQueries({ queryKey: ['sub_bindings'] });
      qc.invalidateQueries({ queryKey: ['connections'] });
    },
  });
}

// ---- 每节点配额:每用户 × 每节点当期用量 ----
export interface NodeUsageRow extends Quota {
  uuid: string; name: string;
  used_gb: Record<string, number>;
  limit_gb: number | null;
  metered_nodes: string[];
  blocked: string[];
}

export function useNodeUsage() {
  return useQuery({
    queryKey: ['node_usage'],
    queryFn: async () => (await client().get('/admin/node_usage/')).data as {
      period?: string;
      rows: NodeUsageRow[];
      nodes?: string[];
      month?: string;
      current?: boolean;
      automatic_off?: boolean;
      observed?: Record<string, { since: number; updated: number; stale: boolean; unmatched: number }>;
    },
    refetchInterval: 120_000,
  });
}

/** 内核视图:在册节点 Xray 的配置面与内核计量。采集要逐台 SSH,给足超时。 */
export type KernelInbound = {
  tag?: string; protocol?: string; port?: number; network?: string; security?: string;
  clients?: number; sniffing?: boolean;
  encryption?: { scheme?: string; key_fp?: string | null; post_quantum?: boolean };
  reality?: {
    dest?: string; serverNames?: string[]; shortIds?: number;
    privateKey_fp?: string | null; mldsa65Seed_fp?: string | null;
  };
};
export type KernelNode = {
  code: string; address?: string; ok?: boolean; error?: string;
  version?: string; active?: string; started?: string;
  log?: { loglevel?: string };
  inbounds?: KernelInbound[];
  outbounds?: { tag?: string; protocol?: string }[];
  routing?: { domainStrategy?: string; rules?: unknown[]; balancers?: unknown[] };
  policy?: { levels?: Record<string, { statsUserUplink?: boolean; statsUserOnline?: boolean }> };
  stats?: {
    inbound?: Record<string, { uplink?: number; downlink?: number }>;
    outbound?: Record<string, { uplink?: number; downlink?: number }>;
    users_counted?: number; established?: number; client_ips?: number;
  };
};
export interface PathQuality {
  code: string; transport: 'tcp' | 'vision' | 'h3'; ok: boolean; ms: number | null;
  median: number | null; jitter: number | null; samples: number;
  targets: number; success: number; score: number | null;
}

export function useNetworkQuality() {
  return useQuery({
    queryKey: ['network-quality'],
    queryFn: async () => (await client().get('/admin/network_quality/')).data as {
      at: number | null; stale: boolean; preferred: string | null; rows: PathQuality[];
    },
    refetchInterval: 30000,
  });
}

export function useKernel() {
  return useQuery({
    queryKey: ['kernel'],
    queryFn: async () => (await slowClient().get('/admin/kernel/')).data as {
      generated: number;
      nodes: KernelNode[];
      assurance: {
        keys_distinct: boolean | null;
        local_repeats?: number;
        shared_keys: Record<string, string[]>;
        post_quantum_nodes: string[];
        nodes_total: number; nodes_ok: number;
      };
    },
    refetchInterval: 120_000,
  });
}

/** 入网策略:读当前处置方式与作用范围。 */
export type WatchView = {
  patterns?: string[]; groups?: number; strikes?: number; action?: string;
  enabled?: boolean; at_count?: number; dm_count?: number;
  require?: { cc?: string; region?: string; isp_keywords?: string[] };
};
export function useAlertConfig() {
  return useQuery({
    queryKey: ['alert_config'],
    queryFn: async () => (await client().get('/admin/alert_config/')).data as {
      enabled?: boolean; feishu_configured?: boolean; network_watch?: WatchView; offsite_watch?: WatchView;
    },
    refetchInterval: 60_000,
  });
}
/** 只提交处置方式与阈值。作用范围(patterns)与判据(require)不在此提交 ——
 *  后端也只接受这几个键,界面上改不了"对谁生效"。 */
export function useSetWatch() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: { action?: string; strikes?: number; enabled?: boolean }) =>
      (await client().post('/admin/alert_config/', { network_watch: body })).data,
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['alert_config'] }); },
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

interface CDNMode { enabled: boolean; verified: boolean; revision: number; write: boolean }
export function useCDNMode() {
  const qc = useQueryClient();
  const queryKey = ['cdn-mode'];
  const state = useQuery({
    queryKey, queryFn: async () => (await client().get<CDNMode>('/admin/cdn/')).data,
    refetchInterval: 30000, retry: false,
  });
  const change = useMutation({
    mutationFn: async (change: Pick<CDNMode, 'enabled' | 'revision'>) =>
      (await client().put<CDNMode>('/admin/cdn/', change)).data,
    onSuccess: (data) => qc.setQueryData(queryKey, data),
    onError: () => qc.invalidateQueries({ queryKey }),
    retry: false,
  });
  return { state, change };
}

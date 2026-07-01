// Panel connection config (persisted locally). The panel talks to the
// Hiddify v2 admin API: <apiBase>/admin/...  with header Hiddify-API-Key.
export interface PanelConfig {
  apiBase: string; // e.g. https://93.179.112.188/IIzXdBdOxU4uNYn00LmJ/api/v2
  apiKey: string; // admin uuid
}

const KEY = 'panai.panel.config';

export function loadConfig(): PanelConfig | null {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return null;
    const c = JSON.parse(raw) as PanelConfig;
    return c.apiBase && c.apiKey ? c : null;
  } catch {
    return null;
  }
}

export function saveConfig(c: PanelConfig) {
  localStorage.setItem(KEY, JSON.stringify(c));
}

export function clearConfig() {
  localStorage.removeItem(KEY);
}

// 主登录方式:直接用管理员密钥(本面板自有后端,同源反代 /api/v2)。
export function configFromKey(key: string): PanelConfig | null {
  const k = key.trim();
  if (!k) return null;
  return { apiBase: `${window.location.origin}/api/v2`, apiKey: k };
}

// 兼容:也接受粘贴整条链接,从中提取密钥(第2段;无第2段则取第1段)。
export function parseAdminLink(link: string): PanelConfig | null {
  const raw = link.trim();
  if (!raw) return null;
  try {
    const u = new URL(raw);
    const parts = u.pathname.split('/').filter(Boolean);
    const k = parts[1] || parts[0];
    return k ? { apiBase: `${window.location.origin}/api/v2`, apiKey: k } : null;
  } catch {
    // 不是 URL,就当成裸密钥
    return configFromKey(raw);
  }
}

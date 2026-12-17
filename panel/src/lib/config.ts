// Remove legacy bearer credentials without reading or replaying them.
try { localStorage.removeItem('panai.panel.config'); } catch { /* Storage disabled */ }

export const apiBase = '/api/v2';
export const panelHeaders = { 'X-Panel-Request': '1', Accept: 'application/json' };

async function session(action: 'login' | 'logout', key?: string) {
  const response = await fetch(apiBase + '/session/' + action + '/', {
    method: 'POST', credentials: 'same-origin', mode: 'same-origin', redirect: 'error',
    headers: key ? { ...panelHeaders, 'Hiddify-API-Key': key } : panelHeaders,
    signal: AbortSignal.timeout(15000),
  });
  if (response.status !== 204) throw new Error('会话操作失败');
}

export async function login(value: string) {
  let key = value.trim();
  if (/^https?:\/\//i.test(key)) {
    const parts = new URL(key).pathname.split('/').filter(Boolean);
    key = parts[1] || parts[0] || '';
  }
  if (!key) throw new Error('缺少管理员密钥');
  await session('login', key);
}

export async function logout() {
  try {
    await session('logout');
    location.replace('/#/login');
    location.reload();
  } catch {
    window.alert('未能确认会话已注销，请重试。');
  }
}

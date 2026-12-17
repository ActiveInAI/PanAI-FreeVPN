import { apiBase, panelHeaders } from './config';

export async function passkey(action: 'login' | 'register' | 'remove', key?: string) {
  const send = async (suffix: string, value?: Credential) => {
    const response = await fetch(apiBase + '/passkey/' + action + '/' + suffix, {
      method: 'POST', credentials: 'same-origin', mode: 'same-origin', redirect: 'error',
      headers: { ...panelHeaders, 'Content-Type': 'application/json', ...(key ? { 'Hiddify-API-Key': key.trim() } : {}) },
      body: value ? JSON.stringify(value) : undefined, signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error('通行密钥操作未完成');
    return response;
  };
  if (action === 'remove') { await send(''); return; }
  const options = (await (await send('?begin')).json()).publicKey;
  const response = action === 'register'
    ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
    : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
  if (!response) throw new Error('未取得验证结果');
  await send('?finish', response);
}

export const supported = typeof PublicKeyCredential !== 'undefined'
  && !!PublicKeyCredential.parseCreationOptionsFromJSON && !!PublicKeyCredential.parseRequestOptionsFromJSON;

import { useState } from 'react';
import { Button, Card, CardContent, Stack, TextField, Typography } from '@mui/material';
import { passkey, supported } from '../lib/passkey';

export default function PasskeySettings() {
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  async function change(action: 'register' | 'remove') {
    if (!key.trim() || busy) return;
    if (action === 'remove' && !confirm('移除本账号在当前面板节点上登记的通行密钥？')) return;
    setBusy(true);
    setMessage('');
    try {
      await passkey(action, key);
      setMessage(action === 'register' ? '通行密钥已登记' : '通行密钥已移除');
    } catch {
      setMessage('操作未完成，请检查管理员密钥。更换通行密钥前请先移除原有登记。');
    } finally {
      setKey('');
      setBusy(false);
    }
  }
  return <Card><CardContent><Stack spacing={1.5}>
    <Typography variant="h6">通行密钥</Typography>
    <Typography variant="body2">每个账号在当前主节点可登记一把通行密钥。请保管好管理员密钥，主备切换或设备丢失后仍可使用。</Typography>
    <Stack direction="row" sx={{ gap: 1, flexWrap: 'wrap' }}>
      <TextField type="password" label="重新输入管理员密钥" autoComplete="off" size="small"
        value={key} onChange={event => setKey(event.target.value)} />
      <Button disabled={!supported || busy || !key.trim()} onClick={() => change('register')}>登记通行密钥</Button>
      <Button disabled={busy || !key.trim()} onClick={() => change('remove')}>移除登记</Button>
    </Stack>
    <Typography role="status">{message || (!supported && '当前浏览器不支持登记通行密钥')}</Typography>
  </Stack></CardContent></Card>;
}

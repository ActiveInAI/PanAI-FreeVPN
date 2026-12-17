import { passkey, supported } from '../lib/passkey';
import { useState } from 'react';
import { Box, Card, CardContent, TextField, Button, Typography, Alert, Stack } from '@mui/material';
import { BrandWordmark } from '../components/Brand';
import { login } from '../lib/config';
import { verifyKey } from '../lib/api';

export default function Login() {
  const [key, setKey] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  async function connect(usePasskey = false) {
    setErr('');
    if (busy || (!usePasskey && !key.trim())) return;
    setBusy(true);
    try {
      if (usePasskey) await passkey('login');
      else await login(key);
      if (!await verifyKey()) throw new Error();
      window.location.replace('/#/');
      window.location.reload();
    } catch {
      setBusy(false);
      setKey('');
      setErr(usePasskey ? '通行密钥验证未完成，可使用管理员密钥登录。' : '密钥无效或面板不可达。请检查管理员密钥与网络。');
    }
  }

  return (
    <Box sx={{ minHeight: '100vh', display: 'grid', placeItems: 'center', p: 2,
      background: 'radial-gradient(900px 500px at 50% -10%, rgba(244,197,66,.12), transparent)' }}>
      <Card sx={{ width: '100%', maxWidth: 460 }}>
        <CardContent sx={{ p: 4 }}>
          <Box sx={{ display: 'flex', justifyContent: 'center', mb: 2 }}>
            <BrandWordmark />
          </Box>
          <Typography variant="h5" align="center" sx={{ mb: 0.5 }}>欢迎回来</Typography>
          <Typography variant="body2" align="center" color="text.secondary" sx={{ mb: 3 }}>
            输入管理员密钥进入控制台
          </Typography>
          <Stack spacing={2}>
            <TextField label="管理员密钥 (Admin Key)" fullWidth type="password"
              placeholder="粘贴管理员密钥"
              value={key} onChange={(e) => setKey(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') connect(); }} />
            {err && <Alert severity="error">{err}</Alert>}
            <Button variant="contained" size="large" onClick={() => connect()} disabled={busy}>
              {busy ? '验证中…' : '进入控制台'}
            </Button>
            {supported && <Button disabled={busy} onClick={() => connect(true)}>使用通行密钥登录</Button>}
          </Stack>
        </CardContent>
      </Card>
    </Box>
  );
}

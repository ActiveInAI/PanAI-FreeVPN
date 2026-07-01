import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Box, Card, CardContent, TextField, Button, Typography, Alert, Stack } from '@mui/material';
import { BrandWordmark } from '../components/Brand';
import { configFromKey, parseAdminLink, saveConfig, clearConfig } from '../lib/config';
import { verifyKey } from '../lib/api';

export default function Login() {
  const navigate = useNavigate();
  const [key, setKey] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  async function connect() {
    setErr('');
    // 优先当作裸密钥;也兼容粘贴整条链接
    const cfg = configFromKey(key) ?? parseAdminLink(key);
    if (!cfg) {
      setErr('请输入管理员密钥。');
      return;
    }
    setBusy(true);
    saveConfig(cfg);
    // 用需鉴权的端点校验:密钥错会 401 -> 当场拒登(不再"登录成功却空数据")
    const ok = await verifyKey();
    setBusy(false);
    if (ok) {
      navigate('/');
    } else {
      clearConfig();
      setErr('密钥无效或面板不可达。请检查管理员密钥与网络。');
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
            <Button variant="contained" size="large" onClick={connect} disabled={busy}>
              {busy ? '验证中…' : '进入控制台'}
            </Button>
          </Stack>
        </CardContent>
      </Card>
    </Box>
  );
}

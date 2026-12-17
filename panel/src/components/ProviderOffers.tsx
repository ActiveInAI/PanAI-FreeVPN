import { useState } from 'react';
import {
  Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle,
  Divider, Stack, TextField, Typography,
} from '@mui/material';
import OpenInNewRoundedIcon from '@mui/icons-material/OpenInNewRounded';

const STORAGE = 'panai.provider-offers.v1';
const KUROIT_DEFAULT_ID = '480';
const providers = { kiwivm: '搬瓦工', kuroit: 'Kuroit' } as const;
type Provider = keyof typeof providers;
const empty = { kiwivm: '', kuroit: '', affiliate: '' };

function readOffers() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE) ?? '{}');
    const field = (k: keyof typeof empty) => typeof saved?.[k] === 'string' ? saved[k] : '';
    return { kiwivm: field('kiwivm'), kuroit: field('kuroit'), affiliate: field('affiliate') };
  } catch {
    return empty;
  }
}

// Never use a stored URL directly. Only accept the provider's referral number.
function referralId(value: string) {
  return /^(?:https:\/\/my\.kuroit\.com\/aff\.php\?aff=)?([0-9]{1,16})$/i.exec(value.trim())?.[1];
}

function purchaseUrl(provider: Provider, referral = readOffers().affiliate) {
  if (provider === 'kiwivm') return 'https://bandwagonhost.com/aff.php?aff=81547';
  const id = referral.trim() ? referralId(referral) : KUROIT_DEFAULT_ID;
  return id ? 'https://my.kuroit.com/aff.php?aff=' + id : 'https://www.kuroit.com/';
}

export function ProviderPurchase({ provider, referral, compact = false }: {
  provider: Provider; referral?: string; compact?: boolean;
}) {
  const url = purchaseUrl(provider, referral);
  const affiliate = url.includes('aff.php');
  return (
    <Button size="small" variant={compact ? 'text' : 'outlined'} href={url}
      target="_blank" rel="noopener noreferrer" endIcon={<OpenInNewRoundedIcon />}>
      {compact ? (affiliate ? '购买 VPS' : '官网选购') : '购买' + providers[provider] + ' VPS'}
      {affiliate && '（返佣链接）'}
    </Button>
  );
}

export function ProviderOffers({ onClose }: { onClose: () => void }) {
  const [values, setValues] = useState(readOffers);
  const [notice, setNotice] = useState<{ ok: boolean; text: string }>();
  const invalid = !!values.affiliate.trim() && !referralId(values.affiliate);
  function change(key: keyof typeof empty, value: string) {
    setValues(prev => ({ ...prev, [key]: value }));
    setNotice(undefined);
  }
  async function copy(provider: Provider) {
    try {
      await navigator.clipboard.writeText(values[provider].trim());
      setNotice({ ok: true, text: providers[provider] + ' 优惠码已复制，请在结账页粘贴。' });
    } catch {
      setNotice({ ok: false, text: '无法访问剪贴板，请选中优惠码手动复制。' });
    }
  }
  function save() {
    if (invalid) return;
    const saved = { kiwivm: values.kiwivm.trim(), kuroit: values.kuroit.trim(), affiliate: values.affiliate.trim() };
    try {
      if (Object.values(saved).some(Boolean)) localStorage.setItem(STORAGE, JSON.stringify(saved));
      else localStorage.removeItem(STORAGE);
      setValues(saved);
      setNotice({ ok: true, text: '已保存到当前浏览器。' });
    } catch {
      setNotice({ ok: false, text: '浏览器未允许本地存储，本次更改未保存。' });
    }
  }
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm" aria-labelledby="offers-title">
      <DialogTitle id="offers-title">购买与优惠</DialogTitle>
      <DialogContent>
        <Typography variant="body2" color="text.secondary">
          优惠码需在厂商结账页粘贴，折扣以结账结果为准。返佣链接不保证提供折扣。
        </Typography>
        {(Object.keys(providers) as Provider[]).map(provider => {
          return (
            <Box component="section" key={provider}>
              <Divider sx={{ my: 2 }} />
              <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', mb: 1.5 }}>
                <Typography variant="h6">{providers[provider]}</Typography>
                <ProviderPurchase provider={provider} referral={values.affiliate} compact />
              </Stack>
              <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
                <TextField fullWidth size="small" autoComplete="off" id={'code-' + provider}
                  label={providers[provider] + ' 优惠码'} placeholder="尚未填写" value={values[provider]}
                  onChange={e => change(provider, e.target.value)} slotProps={{ htmlInput: { maxLength: 128 } }} />
                <Button variant="outlined" sx={{ flexShrink: 0 }} disabled={!values[provider].trim()}
                  onClick={() => void copy(provider)}>复制优惠码</Button>
              </Stack>
              {provider === 'kuroit' && <TextField fullWidth size="small" sx={{ mt: 2 }}
                id="affiliate-kuroit" autoComplete="off" label="Kuroit 返佣编号或链接（可选）"
                value={values.affiliate} onChange={e => change('affiliate', e.target.value)}
                placeholder={KUROIT_DEFAULT_ID}
                error={invalid} helperText={invalid ? '请填写数字编号或 https://my.kuroit.com/aff.php?aff=数字' : `默认返佣编号为 ${KUROIT_DEFAULT_ID}，清空并保存即可恢复默认。`} />}
            </Box>
          );
        })}
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1.5 }}>
          仅保存在当前浏览器，同一浏览器的其他使用者也能看到。清空后保存即可移除。请勿填写密码或 API 密钥。
        </Typography>
        {notice && <Alert severity={notice.ok ? 'success' : 'warning'} sx={{ mt: 1 }}>{notice.text}</Alert>}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>关闭</Button>
        <Button variant="contained" disabled={invalid} onClick={save}>保存到本机</Button>
      </DialogActions>
    </Dialog>
  );
}

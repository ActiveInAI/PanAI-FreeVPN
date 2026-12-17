import { Alert, Card, CardContent, FormControlLabel, Stack, Switch, Typography } from '@mui/material';
import { useCDNMode } from '../lib/api';

export function BackupRoute() {
  const { state, change } = useCDNMode();
  const mode = state.data;
  const known = !state.isError && typeof mode?.enabled === 'boolean';
  const blocked = !known || !mode?.write || (!mode.enabled && !mode.verified) || change.isPending;
  return <Card><CardContent>
    <Stack direction="row" sx={{ justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 1 }}>
      <Typography variant="h6">主备线路</Typography>
      <FormControlLabel label="备用线路 CDN" labelPlacement="start"
        control={<Switch disabled={blocked} checked={known && !!mode?.enabled} onChange={(_, enabled) => {
          if (mode && !blocked && window.confirm(enabled ? '启用 CDN？仅影响 XHTTP 备用线路。' : '关闭 CDN 并恢复 XHTTP 直连？'))
            change.mutate({ enabled, revision: mode.revision });
        }} />} />
    </Stack>
    <Typography>主线路 · VLESS + XTLS Vision + REALITY + RAW/TCP</Typography>
    <Typography>备用线路 · VLESS + XHTTP + TLS · {known ? (mode?.enabled ? 'CDN' : '直连') : '状态待核验'}</Typography>
    <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
      完整配置优先选择健康主线。主线全部不可用时切换备用，主线恢复后新连接自动回切。
    </Typography>
    {known && !mode?.verified && <Typography variant="body2" color="text.secondary">CDN 尚未配置或未通过验证，暂不可开启。</Typography>}
    {state.isError && <Alert severity="warning">无法确认 CDN 状态，已暂停操作。</Alert>}
    {change.isError && <Alert severity="error">变更结果未确认，请核对服务器状态。</Alert>}
  </CardContent></Card>;
}

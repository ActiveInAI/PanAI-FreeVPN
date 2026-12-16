// PanAI-FreeVPN — 批量登记归属人与设备
// Copyright (C) 2021 PanAI
//
// 现行口径是按编号称呼(管理专用-001、开发专用-002),告警与报表都用编号,
// 归属留空是正常状态 —— 这个入口是给"需要落到具体人员"的那天准备的,
// 不是一件待办。逐个改 229 次没人会真的做完,所以入口必须是
// "导出 → 在表格里填 → 粘回来"。
//
// 提交前先在本地对一遍名册:编号对不上的行当场标红,而不是提交后才由后端告知。
// 后端同样会回报找不到的行 —— 两道都要有,前端这道是为了让人在提交前就改对。
import { useMemo, useState } from 'react';
import {
  Alert, AlertTitle, Box, Button, Chip, Dialog, DialogActions, DialogContent,
  DialogTitle, Stack, Table, TableBody, TableCell, TableHead, TableRow,
  TextField, Typography,
} from '@mui/material';
import DownloadRoundedIcon from '@mui/icons-material/DownloadRounded';
import UploadFileRoundedIcon from '@mui/icons-material/UploadFileRounded';
import { useCanWrite, useBulkRegister, type ApiUser, type BulkResult, type BulkRow } from '../lib/api';

type Parsed = BulkRow & { line: number; status: 'ok' | 'same' | 'missing' | 'empty' };

// 分隔符按"哪个切出来的列多"来选,不要固定认逗号 —— 从 Excel 复制出来是制表符,
// 从 CSV 另存出来是逗号,两种都会被粘进同一个框里。
function splitCells(line: string): string[] {
  const byTab = line.split('\t');
  const byComma = line.split(',');
  const cells = byTab.length >= byComma.length ? byTab : byComma;
  return cells.map((c) => c.trim().replace(/^"(.*)"$/, '$1').trim());
}

function looksLikeHeader(cells: string[]): boolean {
  const h = (cells[0] || '') + (cells[1] || '');
  return /编号|账号|名称|name|归属|owner/i.test(h);
}

export function parseRows(text: string, users: ApiUser[]): Parsed[] {
  const byName = new Map(users.map((u) => [u.name, u]));
  const out: Parsed[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = i + 1;
    if (!raw.trim()) return;
    const cells = splitCells(raw);
    if (i === 0 && looksLikeHeader(cells)) return;
    const [name, owner, device] = [cells[0] || '', cells[1] || '', cells[2] || ''];
    if (!name) {
      out.push({ line, name, owner, device, status: 'empty' });
      return;
    }
    const u = byName.get(name);
    if (!u) {
      out.push({ line, name, owner, device, status: 'missing' });
      return;
    }
    // 后端只在值非空且与现值不同时才写。前端用同一条判据预告结果,
    // 免得人提交完看到"更新 0 条"以为失败。
    const willChange =
      (!!owner && owner !== (u.owner || '')) || (!!device && device !== (u.device || ''));
    out.push({ line, name, owner, device, status: willChange ? 'ok' : 'same' });
  });
  return out;
}

function downloadCsv(users: ApiUser[]) {
  const head = '编号,归属人,设备\n';
  const body = users
    .map((u) => [u.name, u.owner || '', u.device || ''].map(csvCell).join(','))
    .join('\n');
  // BOM:没有它 Excel 会把中文编号读成乱码,人会以为导出坏了。
  const blob = new Blob(['﻿' + head + body], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `Arch-GPT-VPN-名册-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function csvCell(v: string): string {
  return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
}

const STATUS: Record<Parsed['status'], { label: string; color: 'success' | 'default' | 'error' }> = {
  ok: { label: '将更新', color: 'success' },
  same: { label: '无变化', color: 'default' },
  missing: { label: '名册中无此编号', color: 'error' },
  empty: { label: '缺编号', color: 'error' },
};

export default function BulkRegister({ open, onClose, users }: {
  open: boolean; onClose: () => void; users: ApiUser[];
}) {
  const [text, setText] = useState('');
  const [result, setResult] = useState<BulkResult | null>(null);
  const [err, setErr] = useState('');
  const bulk = useBulkRegister();
  const canWrite = useCanWrite();

  const rows = useMemo(() => parseRows(text, users), [text, users]);
  const ok = rows.filter((r) => r.status === 'ok');
  const bad = rows.filter((r) => r.status === 'missing' || r.status === 'empty');
  const filled = users.filter((u) => u.owner || u.device).length;

  async function submit() {
    setErr('');
    setResult(null);
    try {
      const r = await bulk.mutateAsync(
        ok.map(({ name, owner, device }) => ({ name, owner, device })),
      );
      setResult(r);
    } catch (e) {
      setErr((e as Error).message || '提交失败');
    }
  }

  function close() {
    setText('');
    setResult(null);
    setErr('');
    onClose();
  }

  return (
    <Dialog open={open} onClose={close} maxWidth="md" fullWidth>
      <DialogTitle>批量登记归属人与设备</DialogTitle>
      <DialogContent>
        <Alert severity="info" sx={{ mb: 2 }}>
          <AlertTitle>只写归属人与设备两个字段</AlertTitle>
          不改配额、不改开关、不动订阅。当前 {users.length} 个账号中已填写
          <strong> {filled} </strong>个。
          现行口径是<strong>按编号称呼</strong>(管理专用-001、开发专用-002),
          告警与报表都用编号 —— 这里留空是正常的。需要落到具体人员时再填。
        </Alert>

        <Stack direction="row" spacing={1} sx={{ mb: 2 }}>
          <Button size="small" variant="outlined" startIcon={<DownloadRoundedIcon />}
                  onClick={() => downloadCsv(users)}>
            导出当前名册 CSV
          </Button>
          <Typography variant="caption" color="text.secondary" sx={{ alignSelf: 'center' }}>
            在 Excel 里填好「归属人 / 设备」两列,再整表复制粘回下面
          </Typography>
        </Stack>

        <TextField
          label="粘贴表格(每行:编号 · 归属人 · 设备;制表符或逗号分隔)"
          placeholder={'开发专用-001\t张三\tThinkPad X1\n开发专用-002,李四,MacBook Air'}
          multiline minRows={6} maxRows={14} fullWidth value={text}
          onChange={(e) => setText(e.target.value)}
          slotProps={{ htmlInput: { style: { fontFamily: 'monospace', fontSize: 13 } } }}
        />

        {rows.length > 0 && (
          <Box sx={{ mt: 2 }}>
            <Stack direction="row" spacing={1} sx={{ mb: 1 }}>
              <Chip size="small" color="success" label={`将更新 ${ok.length}`} />
              <Chip size="small" label={`无变化 ${rows.length - ok.length - bad.length}`} />
              {bad.length > 0 && <Chip size="small" color="error" label={`有问题 ${bad.length}`} />}
            </Stack>
            <Box sx={{ maxHeight: 260, overflow: 'auto' }}>
              <Table size="small" stickyHeader>
                <TableHead>
                  <TableRow>
                    <TableCell>行</TableCell><TableCell>编号</TableCell>
                    <TableCell>归属人</TableCell><TableCell>设备</TableCell>
                    <TableCell>状态</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {rows.map((r) => (
                    <TableRow key={r.line}>
                      <TableCell>{r.line}</TableCell>
                      <TableCell sx={{ fontFamily: 'monospace' }}>{r.name || '—'}</TableCell>
                      <TableCell>{r.owner || '—'}</TableCell>
                      <TableCell>{r.device || '—'}</TableCell>
                      <TableCell>
                        <Chip size="small" variant="outlined"
                              color={STATUS[r.status].color}
                              label={STATUS[r.status].label} />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Box>
          </Box>
        )}

        {bad.length > 0 && (
          <Alert severity="warning" sx={{ mt: 2 }}>
            有 {bad.length} 行编号对不上名册,提交时会<strong>跳过这些行</strong>。
            先核对编号(如 <code>开发专用-001</code>),不要用姓名或备注。
          </Alert>
        )}
        {err && <Alert severity="error" sx={{ mt: 2 }}>{err}</Alert>}
        {result && (
          <Alert severity={result.not_found.length ? 'warning' : 'success'} sx={{ mt: 2 }}>
            <AlertTitle>已提交 {result.total} 行,实际更新 {result.changed} 条</AlertTitle>
            {result.not_found.length > 0 && (
              <>服务端未找到:{result.not_found.slice(0, 12).join('、')}
                {result.not_found.length > 12 && ` 等 ${result.not_found.length} 条`}</>
            )}
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={close}>关闭</Button>
        <Button variant="contained" startIcon={<UploadFileRoundedIcon />}
                disabled={!canWrite || !ok.length || bulk.isPending} onClick={submit}>
          {bulk.isPending ? '提交中…' : `提交 ${ok.length} 条`}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

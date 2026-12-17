import { expect, test } from 'bun:test';
import { memberPortal } from '../src/lib/memberPortal';

test('member file embeds one subscription and a local QR image', async () => {
  const url = 'https://example.invalid/u0123456789abcdef';
  const html = await memberPortal(url);
  expect(html).toContain(url);
  expect(html).toContain('data:image/png;base64,');
  expect(html).not.toContain('localStorage');
  expect(html).not.toContain('/admin/');
  expect(html).not.toContain('<script src');
});

test('reject unrelated, cleartext and credential-bearing links', async () => {
  for (const input of ['http://example.invalid/u0123456789', 'https://example.invalid/admin/',
    'https://user@example.invalid/u0123456789', 'javascript:alert(1)']) {
    await expect(memberPortal(input)).rejects.toThrow();
  }
});

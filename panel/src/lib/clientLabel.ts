// 仅替换展示名称。原始 UA、绑定键和风险判断保持不变。
export function maskClientName(value?: string | null): string {
  return (value ?? '').replace(/(?<![a-z0-9_-])opengodai-freevpn(?![a-z0-9_-])/gi, '专用客户端');
}

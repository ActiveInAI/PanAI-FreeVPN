// PanAI-FreeVPN — 生产事实的单一取数点
// Copyright (C) 2021 PanAI
//
// 面板里多处要显示"内核版本 / 伪装域名 / 加密方案 / 端口 / 节点清单"。
// 这些曾经在每个页面各写死一份,于是 NZL-AKL-A1 上线后仪表板一直只报三个节点,
// 而设置页写着 "Xray-core (latest)" —— 没人知道 latest 是几。
// 抽到这里:改一处、全站跟着变;更重要的是**只有一处会脱节**。
import { useKernel, useNodeTraffic } from './api';

export function useEncryptionFacts() {
  const k = useKernel();
  const nt = useNodeTraffic();
  const ok = (k.data?.nodes ?? []).filter((n) => n.ok !== false);
  const inb = ok
    .map((n) => (n.inbounds ?? []).find((i) => i.protocol === 'vless'))
    .filter((i): i is NonNullable<typeof i> => !!i);
  const uniq = (xs: (string | undefined)[]) => [...new Set(xs.filter(Boolean) as string[])];
  // 四台不一致时如实说"不一致",不要挑一个当代表 —— 少报一个节点正是原来的毛病。
  const join = (xs: string[], empty: string) =>
    xs.length === 0 ? empty : xs.length === 1 ? xs[0] : `不一致:${xs.join(' / ')}`;

  // 节点回的是整串 "Xray 26.7.28 (Xray, Penetrates Everything.) Custom (go1.26.5 ...)",
  // 只取版本号。取不出来就原样显示,不要猜一个出来。
  const verOf = (s?: string) => (s ? (s.match(/\b\d+\.\d+\.\d+\b/)?.[0] ?? s) : undefined);
  const versions = uniq(ok.map((n) => verOf(n.version)));
  const dests = uniq(inb.map((i) => i.reality?.dest));
  const schemes = uniq(inb.map((i) => i.encryption?.scheme));
  const ports = uniq(ok.map(n => {
    const values = new Set(n.inbounds?.filter(i => i.protocol === 'vless' && i.port).map(i => i.port));
    return [...values].sort((a, b) => Number(a) - Number(b)).join(' / ');
  }));
  const labels = (nt.data?.nodes ?? []).map((n) => n.label || n.code);
  const pq = inb.length > 0 && inb.every((i) => i.encryption?.post_quantum);

  return {
    core: versions.length ? `Xray-core ${join(versions, '')}` : '取不到',
    reality: dests.length ? `REALITY · 伪装 ${join(dests, '')}` : '取不到',
    crypto: schemes.length
      ? `${pq ? 'ML-KEM-768 后量子' : '⚠ 非后量子'} (${join(schemes, '')})`
      : '取不到',
    port: ports.length > 1 ? '各节点不同，详见节点页' : ports[0] || '未获取',
    nodes: labels.length ? `${labels.join(' · ')}(${labels.length} 个)` : '取不到',
    pq,
  };
}


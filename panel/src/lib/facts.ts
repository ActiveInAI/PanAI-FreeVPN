// PanAI-FreeVPN — 节点页、设置和仪表板共用的采集结果
// Copyright (C) 2021 PanAI
import { useKernel, useNodeTraffic } from './api';
import type { KernelNode, NodeTraffic } from './api';

const unique = (xs: (string | undefined)[]) =>
  [...new Set(xs.filter((x): x is string => !!x))];

export function inboundFacts(node?: KernelNode) {
  const listeners = node?.ok === true
    ? (node.inbounds ?? []).filter(i => i.protocol === 'vless') : [];
  const transports = unique(listeners.map(i => i.network && i.security
    ? `${i.network.toUpperCase()} / ${i.security.toUpperCase()}` : undefined));
  const encrypted = listeners.length > 0 && listeners.every(i => !!i.encryption?.key_fp);
  return {
    listeners, encrypted, transports,
    ports: [...new Set(listeners.flatMap(i => i.port ? [i.port] : []))].sort((a, b) => a - b),
    complete: listeners.length > 0 && listeners.every(i => !!i.network && !!i.security && !!i.port),
  };
}

export function needsProviderCheck(t: Pick<NodeTraffic, 'provider' | 'api_status' | 'source'>) {
  return t.provider === 'kuroit' && (t.api_status !== 'verified' || t.source !== 'kuroit');
}

export function fleetFacts(nodes: KernelNode[], expected: string[]) {
  const codes = new Set(nodes.map(n => n.code));
  const complete = nodes.length > 0 && codes.size === nodes.length && codes.size === expected.length
    && new Set(expected).size === expected.length && expected.every(code => code && codes.has(code));
  const facts = nodes.map(inboundFacts);
  const versions = unique(nodes.map(n => n.version?.match(/\b\d+\.\d+\.\d+\b/)?.[0]));
  const known = complete && facts.every(f => f.complete);
  const all = facts.flatMap(f => f.listeners);
  const schemes = unique(all.map(i => i.encryption?.scheme));
  const ports = unique(facts.map(f => f.ports.join(' / ')));
  const checked = known && facts.every(f => f.encrypted)
    && all.every(i => typeof i.encryption?.post_quantum === 'boolean' && i.encryption.scheme);
  const pq = checked && all.every(i => i.encryption?.post_quantum === true);
  const same = (items: string[]) => items.length === 1 ? items[0] : `不一致（${items.join('、')}）`;
  return {
    core: complete && nodes.every(n => n.ok === true && n.version?.match(/\b\d+\.\d+\.\d+\b/))
      ? `Xray-core ${same(versions)}` : '未核验',
    transport: known ? unique(facts.flatMap(f => f.transports)).join(' · ') : '未核验',
    crypto: checked ? (pq ? 'ML-KEM-768 后量子' : '部分或全部入站未启用后量子加密') + `（${same(schemes)}）` : '未核验',
    port: known ? (ports.length === 1 ? ports[0] : '各节点不同，详见节点页') : '未核验',
    pq,
  };
}

export function useEncryptionFacts() {
  const kernel = useKernel();
  const traffic = useNodeTraffic();
  const nodes = traffic.isError ? [] : traffic.data?.nodes ?? [];
  return {
    ...fleetFacts(kernel.isError ? [] : kernel.data?.nodes ?? [], nodes.map(n => n.code)),
    nodes: nodes.length ? nodes.map(n => n.label || n.code).join(' · ') + `（${nodes.length} 个）` : '未获取',
  };
}

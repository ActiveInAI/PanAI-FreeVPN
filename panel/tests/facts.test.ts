import { expect, test } from 'bun:test';
import { fleetFacts, inboundFacts, needsProviderCheck } from '../src/lib/facts';

function sample() {
  return {
    code: 'node', ok: true, version: 'Xray 26.11.9',
    inbounds: [
      { protocol: 'vless', network: 'tcp', security: 'reality', port: 4443,
        encryption: { scheme: 'mlkem', key_fp: 'one', post_quantum: true } },
      { protocol: 'vless', network: 'xhttp', security: 'tls', port: 443,
        encryption: { scheme: 'mlkem', key_fp: 'one', post_quantum: true } },
    ],
  };
}

test('all VLESS listeners contribute to the transport and encryption summary', () => {
  const node = sample();
  expect(inboundFacts(node).ports).toEqual([443, 4443]);
  expect(fleetFacts([node], ['node'])).toMatchObject({
    core: 'Xray-core 26.11.9', transport: 'TCP / REALITY · XHTTP / TLS', pq: true,
  });
  node.inbounds[1].encryption.post_quantum = false;
  expect(fleetFacts([node], ['node']).pq).toBe(false);
});

test('partial, duplicated, and failed probes cannot certify the whole fleet', () => {
  const node = sample();
  expect(fleetFacts([node], ['node', 'other']).crypto).toBe('未核验');
  expect(fleetFacts([node, node], ['node', 'node']).pq).toBe(false);
  expect(fleetFacts([{ ...node, ok: false }], ['node']).transport).toBe('未核验');
  node.inbounds[0].encryption.key_fp = '';
  expect(fleetFacts([node], ['node']).crypto).toBe('未核验');
});

test('fallback counters do not cover up a Kuroit collection error', () => {
  expect(needsProviderCheck({ provider: 'kuroit', api_status: 'access_denied', source: 'vnstat' })).toBe(true);
  expect(needsProviderCheck({ provider: 'kuroit', api_status: 'verified', source: 'kuroit' })).toBe(false);
  expect(needsProviderCheck({ provider: 'kiwivm', source: 'kiwivm' })).toBe(false);
});

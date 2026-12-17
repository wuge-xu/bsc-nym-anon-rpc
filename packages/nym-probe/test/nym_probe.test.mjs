import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';

import {
  buildRoutingReport,
  canonicalStringify,
  defaultFlowSpecs,
  evaluateBypass,
  evaluateFlowConsistency,
  isAllowedReadOnlyMethod,
  median,
  sanitizeDirectIp,
  sanitizeRpcParams,
  signPayload,
} from '../src/probe.mjs';
import { createAnonRpcHandler } from '../src/proxy.mjs';

test('read-only allowlist admits BSC telemetry methods and blocks mutating/signing RPCs', () => {
  for (const okMethod of ['eth_chainId', 'eth_blockNumber', 'eth_gasPrice', 'eth_getBalance', 'eth_call']) {
    assert.equal(isAllowedReadOnlyMethod(okMethod), true);
  }
  for (const badMethod of ['eth_sendRawTransaction', 'eth_sendTransaction', 'personal_sign', 'eth_accounts']) {
    assert.equal(isAllowedReadOnlyMethod(badMethod), false);
    assert.throws(() => sanitizeRpcParams(badMethod, []), /Disallowed or mutating/);
  }
});

test('sanitizeRpcParams strips accidental sender `from` field in eth_call to prevent wallet correlation', () => {
  const cleaned = sanitizeRpcParams('eth_call', [
    {
      from: '0x1111111111111111111111111111111111111111',
      to: '0x55d398326f99059fF775485246999027B3197955',
      data: '0x18160ddd',
    },
    'latest',
  ]);
  assert.deepEqual(cleaned, [{ to: '0x55d398326f99059fF775485246999027B3197955', data: '0x18160ddd' }, 'latest']);
  assert.equal('from' in cleaned[0], false);
});

test('evaluateBypass asserts zero_direct_app_sockets=true when app opens zero clearnet sockets', () => {
  const clean = evaluateBypass([
    { phase: 'setup', host: 'validator.nymtech.net', port: 443 },
    { phase: 'setup', host: 'norway1.nymgateway.com', port: 9001 },
    { phase: 'baseline', host: 'bsc-dataseed.bnbchain.org', port: 443 },
  ]);
  assert.equal(clean.zeroDirectAppSockets, true);
  assert.deepEqual(clean.bypassHosts, []);
  assert.equal(clean.appSocketsTotal, 0);

  const leaked = evaluateBypass([
    { phase: 'setup', host: 'validator.nymtech.net', port: 443 },
    { phase: 'app', host: 'bsc-dataseed.bnbchain.org', port: 443 },
  ]);
  assert.equal(leaked.zeroDirectAppSockets, false);
  assert.deepEqual(leaked.bypassHosts, ['bsc-dataseed.bnbchain.org:443']);
});

test('evaluateFlowConsistency handles monotonic BSC block tips and exact chainId checks', () => {
  assert.equal(evaluateFlowConsistency('eth_chainId', '0x38', '0x38').consistent, true);
  assert.equal(evaluateFlowConsistency('eth_chainId', '0x38', '0x61').consistent, false);
  assert.equal(evaluateFlowConsistency('eth_blockNumber', '0x8561a65', '0x8561a9f').consistent, true);
  assert.equal(evaluateFlowConsistency('eth_blockNumber', '0x8561a9f', '0x8561a65').consistent, false);
  assert.equal(evaluateFlowConsistency('eth_gasPrice', '0x3b9aca00', '0x3b9aca00').consistent, true);
});

test('buildRoutingReport sanitizes direct IP and produces verifiable Ed25519 attestation', () => {
  const specs = defaultFlowSpecs();
  const mixResults = Object.fromEntries(
    specs.map((s) => [s.name, { samples_ms: [1100], median_ms: 1100, result: s.method === 'eth_chainId' ? (s.chain === 'bsc-mainnet' ? '0x38' : '0x61') : '0x8561a65' }])
  );
  const directResults = Object.fromEntries(
    specs.map((s) => [s.name, { samples_ms: [140], median_ms: 140, result: s.method === 'eth_chainId' ? (s.chain === 'bsc-mainnet' ? '0x38' : '0x61') : '0x8561a70' }])
  );
  const receipt = buildRoutingReport({
    mainRpc: 'https://bsc-dataseed.bnbchain.org',
    testRpc: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
    mixEcho: { url: 'https://api.ipify.org', ip: '150.251.113.128' },
    directIp: '198.51.100.42',
    tunnelSetupMs: 4200,
    runsPerFlow: 1,
    flowSpecs: specs,
    mixResults,
    directResults,
    connections: [
      { phase: 'setup', host: 'validator.nymtech.net', port: 443 },
      { phase: 'setup', host: 'norway1.nymgateway.com', port: 9001 },
    ],
  });

  assert.equal(receipt.payload.runtime.zero_direct_app_sockets, true);
  assert.equal(receipt.payload.bypass_check.zero_direct_app_sockets, true);
  assert.equal(receipt.payload.source_ip_check.ips_differ, true);
  assert.equal(JSON.stringify(receipt).includes('198.51.100.42'), false);
  assert.equal(median([100, 300, 200]), 200);
  assert.equal(sanitizeDirectIp('198.51.100.42').direct_ip_masked.startsWith('203.0.113.0/24'), true);

  // Verify Ed25519 signature offline
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, Buffer.from(receipt.attestation.public_key_hex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
  const canonical = canonicalStringify(receipt.payload);
  const ok = crypto.verify(
    null,
    Buffer.from(canonical, 'utf8'),
    pubKey,
    Buffer.from(receipt.attestation.signature_hex, 'hex')
  );
  assert.equal(ok, true);
});

test('local anon-rpc proxy routes read-only RPC via mixFetch, blocks mutating RPC, and fails closed', async () => {
  let failTransport = false;
  const mockMixFetch = async (url, init) => {
    if (failTransport) throw new Error('mixnet gateway disconnected');
    const body = JSON.parse(init.body);
    return {
      ok: true,
      status: 200,
      json: async () => ({ jsonrpc: '2.0', id: body.id, result: url.includes('prebsc') ? '0x61' : '0x38' }),
    };
  };

  const handler = createAnonRpcHandler({ transportFetch: mockMixFetch });
  const server = http.createServer((req, res) => handler(req, res));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const okResp = await fetch(`${base}/`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'eth_chainId', params: [] }),
    });
    assert.equal(okResp.status, 200);
    assert.deepEqual(await okResp.json(), { jsonrpc: '2.0', id: 7, result: '0x38' });

    const testResp = await fetch(`${base}/testnet`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'eth_chainId', params: [] }),
    });
    assert.equal(testResp.status, 200);
    assert.deepEqual(await testResp.json(), { jsonrpc: '2.0', id: 8, result: '0x61' });

    const blockedResp = await fetch(`${base}/`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'eth_sendRawTransaction', params: ['0x00'] }),
    });
    assert.equal(blockedResp.status, 403);

    failTransport = true;
    const failClosedResp = await fetch(`${base}/`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'eth_blockNumber', params: [] }),
    });
    assert.equal(failClosedResp.status, 503);
    const errJson = await failClosedResp.json();
    assert.equal(errJson.error.code, -32099);

    const healthResp = await fetch(`${base}/health`);
    const health = await healthResp.json();
    assert.equal(health.zero_direct_app_sockets, true);
    assert.equal(health.requests_routed_via_mixnet, 2);
    assert.equal(health.blocked_mutating_requests, 1);
    assert.equal(health.mixnet_errors, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

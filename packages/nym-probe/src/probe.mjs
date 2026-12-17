import crypto from 'node:crypto';
import dc from 'node:diagnostics_channel';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_MAINNET_RPC = 'https://bsc-dataseed.bnbchain.org';
export const DEFAULT_TESTNET_RPC = 'https://data-seed-prebsc-1-s1.bnbchain.org:8545';
export const DEFAULT_ECHO_URLS = ['https://api.ipify.org', 'https://icanhazip.com'];

// Read-only JSON-RPC allowlist for sanitized BNB Smart Chain privacy queries
export const ALLOWED_READONLY_METHODS = new Set([
  'eth_chainId',
  'eth_blockNumber',
  'eth_gasPrice',
  'eth_getBalance',
  'eth_call',
  'net_version',
]);

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX_DATA_RE = /^0x[0-9a-fA-F]*$/;
const HEX_QTY_RE = /^0x[0-9a-fA-F]+$/;
const BLOCK_TAG_RE = /^(latest|earliest|pending|safe|finalized|0x[0-9a-fA-F]+)$/;

export function isSupportedNodeVersion(versionStr = process.versions.node) {
  const [major, minor] = versionStr.split('.').map(Number);
  return major === 22 ? minor >= 17 : major === 24 ? minor >= 2 : major >= 25;
}

export function median(values) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? Number(((sorted[mid - 1] + sorted[mid]) / 2).toFixed(2))
    : Number(sorted[mid].toFixed(2));
}

export function canonicalStringify(value) {
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringify(v)).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function signPayload(payload) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const rawPub = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const canonical = canonicalStringify(payload);
  const digest = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey);
  return {
    algorithm: 'Ed25519',
    public_key_hex: rawPub.toString('hex'),
    payload_sha256: digest,
    signature_hex: sig.toString('hex'),
  };
}

export function isAllowedReadOnlyMethod(method) {
  return typeof method === 'string' && ALLOWED_READONLY_METHODS.has(method);
}

export function sanitizeRpcParams(method, params) {
  if (!isAllowedReadOnlyMethod(method)) {
    throw new Error(`Disallowed or mutating RPC method '${method}'. Only read-only queries are permitted.`);
  }
  const arr = params == null ? [] : params;
  if (!Array.isArray(arr)) {
    throw new Error('JSON-RPC params must be an array.');
  }

  if (method === 'eth_chainId' || method === 'eth_blockNumber' || method === 'eth_gasPrice' || method === 'net_version') {
    if (arr.length > 0) {
      throw new Error(`${method} takes no parameters.`);
    }
    return [];
  }

  if (method === 'eth_getBalance') {
    const [addr, tag = 'latest'] = arr;
    if (typeof addr !== 'string' || !HEX_ADDRESS_RE.test(addr)) {
      throw new Error('eth_getBalance requires a valid 20-byte 0x EVM address.');
    }
    if (typeof tag !== 'string' || !BLOCK_TAG_RE.test(tag)) {
      throw new Error('eth_getBalance block tag must be latest/earliest/pending/safe/finalized or 0x hex.');
    }
    return [addr, tag];
  }

  if (method === 'eth_call') {
    const [callObj, tag = 'latest'] = arr;
    if (!callObj || typeof callObj !== 'object' || Array.isArray(callObj)) {
      throw new Error('eth_call requires a call object.');
    }
    if (typeof callObj.to !== 'string' || !HEX_ADDRESS_RE.test(callObj.to)) {
      throw new Error('eth_call requires a valid target contract address (to).');
    }
    const cleanCall = { to: callObj.to };
    if (callObj.data !== undefined) {
      if (typeof callObj.data !== 'string' || !HEX_DATA_RE.test(callObj.data)) {
        throw new Error('eth_call data must be 0x-prefixed hex.');
      }
      cleanCall.data = callObj.data;
    }
    if (typeof tag !== 'string' || !BLOCK_TAG_RE.test(tag)) {
      throw new Error('eth_call block tag must be latest/earliest/pending/safe/finalized or 0x hex.');
    }
    // Strip any accidental `from` sender address so wallet addresses are not leaked in read-only calls
    return [cleanCall, tag];
  }

  return arr;
}

export function sanitizeDirectIp(directIp) {
  const digestPrefix = crypto.createHash('sha256').update(String(directIp), 'utf8').digest('hex').slice(0, 16);
  return {
    direct_ip_masked: '203.0.113.0/24 (sanitized-per-nym-docs)',
    direct_ip_sha256_prefix: digestPrefix,
  };
}

export function evaluateBypass(connections) {
  const setupConns = connections.filter((c) => c.phase === 'setup');
  const appConns = connections.filter((c) => c.phase === 'app');
  const tunnelHosts = [...new Set(setupConns.map((c) => `${c.host}:${c.port}`))];
  const tunnelHostNames = new Set(setupConns.map((c) => c.host));
  const bypassConnections = appConns.filter((c) => !tunnelHostNames.has(c.host));
  const bypassHosts = [...new Set(bypassConnections.map((c) => `${c.host}:${c.port}`))];
  return {
    tunnelHosts,
    appSocketsTotal: appConns.length,
    bypassHosts,
    zeroDirectAppSockets: bypassHosts.length === 0,
  };
}

export function evaluateFlowConsistency(method, mixResult, directResult) {
  if (typeof mixResult !== 'string' || typeof directResult !== 'string') {
    return { consistent: false, rule: 'string_hex_required' };
  }
  if (method === 'eth_chainId' || method === 'eth_call') {
    return { consistent: mixResult === directResult, rule: 'exact_match' };
  }
  if (method === 'eth_blockNumber') {
    const valid = HEX_QTY_RE.test(mixResult) && HEX_QTY_RE.test(directResult);
    const nonRegressing = valid && BigInt(directResult) >= BigInt(mixResult) && BigInt(mixResult) > 0n;
    return { consistent: nonRegressing, rule: 'monotonic_block_tip' };
  }
  if (method === 'eth_gasPrice' || method === 'eth_getBalance') {
    const valid = HEX_QTY_RE.test(mixResult) && HEX_QTY_RE.test(directResult);
    return { consistent: valid, rule: 'valid_hex_quantity_at_latest' };
  }
  return { consistent: mixResult === directResult, rule: 'exact_match' };
}

export function defaultFlowSpecs(mainRpc = DEFAULT_MAINNET_RPC, testRpc = DEFAULT_TESTNET_RPC) {
  return [
    {
      name: 'bsc_mainnet_eth_chainId',
      chain: 'bsc-mainnet',
      rpc_url: mainRpc,
      method: 'eth_chainId',
      params: [],
    },
    {
      name: 'bsc_mainnet_eth_blockNumber',
      chain: 'bsc-mainnet',
      rpc_url: mainRpc,
      method: 'eth_blockNumber',
      params: [],
    },
    {
      name: 'bsc_mainnet_eth_gasPrice',
      chain: 'bsc-mainnet',
      rpc_url: mainRpc,
      method: 'eth_gasPrice',
      params: [],
    },
    {
      name: 'bsc_mainnet_system_balance',
      chain: 'bsc-mainnet',
      rpc_url: mainRpc,
      method: 'eth_getBalance',
      params: ['0x0000000000000000000000000000000000001000', 'latest'],
    },
    {
      name: 'bsc_mainnet_bep20_usdt_totalSupply',
      chain: 'bsc-mainnet',
      rpc_url: mainRpc,
      method: 'eth_call',
      params: [{ to: '0x55d398326f99059fF775485246999027B3197955', data: '0x18160ddd' }, 'latest'],
    },
    {
      name: 'bsc_testnet_eth_chainId',
      chain: 'bsc-testnet',
      rpc_url: testRpc,
      method: 'eth_chainId',
      params: [],
    },
  ];
}

export function buildRoutingReport({
  mainRpc,
  testRpc,
  mixEcho,
  directIp,
  tunnelSetupMs,
  runsPerFlow,
  flowSpecs,
  mixResults,
  directResults,
  connections,
  failMode = 'closed',
  nodeVersion = process.versions.node,
}) {
  const bypassEval = evaluateBypass(connections);
  const { direct_ip_masked, direct_ip_sha256_prefix } = sanitizeDirectIp(directIp);
  const ipsDiffer = directIp !== mixEcho.ip;

  const latencyFlows = flowSpecs.map((spec) => {
    const mixRes = mixResults[spec.name].result;
    const dirRes = directResults[spec.name].result;
    const consistency = evaluateFlowConsistency(spec.method, mixRes, dirRes);
    return {
      flow: spec.name,
      chain: spec.chain,
      rpc_url: spec.rpc_url,
      method: spec.method,
      runs: runsPerFlow,
      mixnet_median_ms: mixResults[spec.name].median_ms,
      mixnet_samples_ms: mixResults[spec.name].samples_ms,
      direct_median_ms: directResults[spec.name].median_ms,
      direct_samples_ms: directResults[spec.name].samples_ms,
      mixnet_result: mixRes,
      direct_result: dirRes,
      consistency_rule: consistency.rule,
      results_consistent: consistency.consistent,
    };
  });

  const outboundFlows = [
    ...flowSpecs.map((spec) => ({
      flow: spec.name,
      destination: spec.rpc_url,
      route: 'mixnet',
      reason_for_clearnet: null,
    })),
    {
      flow: 'echo_source_ip_mixnet',
      destination: mixEcho.url,
      route: 'mixnet',
      reason_for_clearnet: null,
    },
    {
      flow: 'nym_api_topology_discovery',
      destination: 'https://validator.nymtech.net',
      route: 'clearnet',
      reason_for_clearnet: 'Tunnel bootstrap: mixnet client must download Nym node topology before Sphinx routing.',
    },
    {
      flow: 'nym_entry_gateway_websocket',
      destination: 'wss://<entry-gateway>:9001',
      route: 'clearnet',
      reason_for_clearnet: 'Tunnel carrier: encrypted WebSocket transport carrying Sphinx packets to entry gateway.',
    },
    {
      flow: 'latency_and_ip_baseline',
      destination: `${mixEcho.url} + BSC RPC`,
      route: 'clearnet',
      reason_for_clearnet: 'Explicit post-app baseline benchmark for routing-report latency and IP comparison.',
    },
  ];

  const payload = {
    schema_version: 'nym-bsc-routing-v2',
    project: 'bsc-nym-anon-rpc',
    track: 'Nym — Network Privacy for Wallets, Apps and Agents ($10,000 USD)',
    timestamp_utc: new Date().toISOString(),
    runtime: {
      node_version: nodeVersion,
      mix_fetch_package: '@nymproject/mix-fetch@3.1.2',
      fail_mode: failMode,
      tunnel_setup_ms: tunnelSetupMs,
      zero_direct_app_sockets: bypassEval.zeroDirectAppSockets,
    },
    outbound_flows: outboundFlows,
    source_ip_check: {
      echo_service: mixEcho.url,
      mixnet_exit_ip: mixEcho.ip,
      direct_ip_masked,
      direct_ip_sha256_prefix,
      ips_differ: ipsDiffer,
      passed: ipsDiffer,
    },
    bypass_check: {
      mechanism: 'node:diagnostics_channel (net.client.socket)',
      node_supported: true,
      tunnel_hosts: bypassEval.tunnelHosts,
      app_phase_sockets_total: bypassEval.appSocketsTotal,
      bypass_hosts: bypassEval.bypassHosts,
      bypass_detected: !bypassEval.zeroDirectAppSockets,
      zero_direct_app_sockets: bypassEval.zeroDirectAppSockets,
      passed: bypassEval.zeroDirectAppSockets,
      limits_noted:
        'Detects new TCP connection attempts on main thread after setup; tunnel hosts are allowlisted and baseline phase runs after app flows.',
    },
    latency_comparison: {
      runs_per_flow: runsPerFlow,
      tunnel_setup_ms: tunnelSetupMs,
      flows: latencyFlows,
    },
  };

  return {
    payload,
    attestation: signPayload(payload),
  };
}

export async function fetchIp(fetchFn, echoUrls, timeoutMs) {
  const errors = [];
  for (const url of echoUrls) {
    try {
      const resp = await fetchFn(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (!resp.ok) {
        errors.push(`${url}: HTTP ${resp.status}`);
        continue;
      }
      const ip = (await resp.text()).trim();
      if (!/^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:.]+$/i.test(ip)) {
        errors.push(`${url}: invalid IP body`);
        continue;
      }
      return { url, ip };
    } catch (err) {
      errors.push(`${url}: ${err?.message || String(err)}`);
    }
  }
  throw new Error(`All echo services failed: ${errors.join('; ')}`);
}

export async function rpcPost(fetchFn, url, method, params, timeoutMs) {
  const cleanParams = sanitizeRpcParams(method, params);
  const t0 = performance.now();
  const resp = await fetchFn(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: cleanParams }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) {
    throw new Error(`RPC ${method} HTTP ${resp.status}`);
  }
  const data = await resp.json();
  const elapsedMs = Number((performance.now() - t0).toFixed(2));
  if (data.error) {
    throw new Error(`RPC ${method} error: ${JSON.stringify(data.error)}`);
  }
  return { result: data.result, latency_ms: elapsedMs };
}

export async function runLiveProbe({
  outPath = null,
  runs = 2,
  timeoutMs = 25000,
  mainRpc = process.env.BSC_MAINNET_RPC || DEFAULT_MAINNET_RPC,
  testRpc = process.env.BSC_TESTNET_RPC || DEFAULT_TESTNET_RPC,
  echoUrls = (process.env.NYM_ECHO_URLS || DEFAULT_ECHO_URLS.join(','))
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
} = {}) {
  if (!isSupportedNodeVersion()) {
    throw new Error(
      `Node.js ${process.versions.node} does not publish every socket on net.client.socket. Use 22.17.0+, 24.2.0+, or 25+.`
    );
  }

  const { mixFetch, setupMixTunnel } = await import('@nymproject/mix-fetch');

  const connections = [];
  let phase = 'setup';
  const onSocket = ({ socket }) => {
    const openedIn = phase;
    let host;
    let recorded = false;
    socket.once('lookup', (_err, _addr, _fam, name) => {
      host = name;
    });
    socket.on('connectionAttempt', (ip, port) => {
      if (recorded) return;
      recorded = true;
      connections.push({ phase: openedIn, host: host ?? ip, port });
    });
  };

  dc.subscribe('net.client.socket', onSocket);

  try {
    console.error('[probe] Setting up Nym Mixnet tunnel...');
    const tSetup0 = performance.now();
    await setupMixTunnel();
    const tunnelSetupMs = Number((performance.now() - tSetup0).toFixed(2));
    console.error(`[probe] Tunnel ready in ${tunnelSetupMs} ms`);

    phase = 'app';
    console.error('[probe] Querying exit IP via mixFetch...');
    const mixEcho = await fetchIp(mixFetch, echoUrls, timeoutMs);
    console.error(`[probe] Mixnet exit IP (${mixEcho.url}): ${mixEcho.ip}`);

    const flowSpecs = defaultFlowSpecs(mainRpc, testRpc);
    const mixResults = {};
    for (const spec of flowSpecs) {
      const samples = [];
      let lastResult = null;
      for (let i = 0; i < runs; i += 1) {
        const out = await rpcPost(mixFetch, spec.rpc_url, spec.method, spec.params, timeoutMs);
        samples.push(out.latency_ms);
        lastResult = out.result;
      }
      mixResults[spec.name] = {
        samples_ms: samples,
        median_ms: median(samples),
        result: lastResult,
      };
      console.error(`[probe] Mixnet ${spec.name}: ${lastResult} (${mixResults[spec.name].median_ms} ms)`);
    }

    phase = 'baseline';
    console.error('[probe] Running post-app direct baseline...');
    const directEcho = await fetchIp(fetch, [mixEcho.url, ...echoUrls], timeoutMs);
    const directResults = {};
    for (const spec of flowSpecs) {
      const samples = [];
      let lastResult = null;
      for (let i = 0; i < runs; i += 1) {
        const out = await rpcPost(fetch, spec.rpc_url, spec.method, spec.params, timeoutMs);
        samples.push(out.latency_ms);
        lastResult = out.result;
      }
      directResults[spec.name] = {
        samples_ms: samples,
        median_ms: median(samples),
        result: lastResult,
      };
    }

    const receipt = buildRoutingReport({
      mainRpc,
      testRpc,
      mixEcho,
      directIp: directEcho.ip,
      tunnelSetupMs,
      runsPerFlow: runs,
      flowSpecs,
      mixResults,
      directResults,
      connections,
      failMode: process.env.BNB_SHIELD_FAIL_MODE || 'closed',
    });

    if (outPath) {
      fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
      fs.writeFileSync(outPath, JSON.stringify(receipt, null, 2) + '\n', 'utf8');
      console.error(`[probe] Wrote routing report to ${outPath}`);
    }
    return receipt;
  } finally {
    dc.unsubscribe('net.client.socket', onSocket);
  }
}

import dc from 'node:diagnostics_channel';
import http from 'node:http';
import {
  DEFAULT_MAINNET_RPC,
  DEFAULT_TESTNET_RPC,
  isAllowedReadOnlyMethod,
  sanitizeRpcParams,
} from './probe.mjs';

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new Error(`Invalid JSON body: ${err?.message || String(err)}`));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'access-control-allow-origin': 'http://127.0.0.1',
  });
  res.end(body);
}

/**
 * Create a fail-closed HTTP handler for local anon-rpc JSON-RPC proxying over Nym Mixnet.
 * Never falls back to direct `fetch`; returns JSON-RPC -32099 if the mixnet transport fails.
 */
export function createAnonRpcHandler({
  transportFetch,
  mainnetRpc = DEFAULT_MAINNET_RPC,
  testnetRpc = DEFAULT_TESTNET_RPC,
  timeoutMs = 30000,
  stats = {
    requests_routed_via_mixnet: 0,
    blocked_mutating_requests: 0,
    mixnet_errors: 0,
    bypass_sockets: [],
  },
} = {}) {
  if (typeof transportFetch !== 'function') {
    throw new Error('createAnonRpcHandler requires a mixnet transportFetch function (fail-closed).');
  }

  return async function handleRequest(req, res) {
    const urlPath = (req.url || '/').split('?')[0];

    if (req.method === 'GET' && (urlPath === '/health' || urlPath === '/routing-status')) {
      return sendJson(res, 200, {
        status: 'ok',
        mode: 'fail-closed-mixnet-only',
        zero_direct_app_sockets: stats.bypass_sockets.length === 0,
        bypass_sockets: stats.bypass_sockets,
        requests_routed_via_mixnet: stats.requests_routed_via_mixnet,
        blocked_mutating_requests: stats.blocked_mutating_requests,
        mixnet_errors: stats.mixnet_errors,
        targets: {
          mainnet: mainnetRpc,
          testnet: testnetRpc,
        },
      });
    }

    if (req.method !== 'POST') {
      return sendJson(res, 405, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Only POST JSON-RPC 2.0 requests and GET /health are supported.' },
      });
    }

    let rpcReq;
    try {
      rpcReq = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: err.message },
      });
    }

    const reqId = rpcReq?.id ?? null;
    const method = rpcReq?.method;
    if (!rpcReq || rpcReq.jsonrpc !== '2.0' || typeof method !== 'string') {
      return sendJson(res, 400, {
        jsonrpc: '2.0',
        id: reqId,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 envelope.' },
      });
    }

    if (!isAllowedReadOnlyMethod(method)) {
      stats.blocked_mutating_requests += 1;
      return sendJson(res, 403, {
        jsonrpc: '2.0',
        id: reqId,
        error: {
          code: -32601,
          message: `Method '${method}' blocked by bsc-nym-anon-rpc read-only privacy policy.`,
        },
      });
    }

    let cleanParams;
    try {
      cleanParams = sanitizeRpcParams(method, rpcReq.params);
    } catch (err) {
      return sendJson(res, 400, {
        jsonrpc: '2.0',
        id: reqId,
        error: { code: -32602, message: err.message },
      });
    }

    const targetRpc = urlPath === '/testnet' ? testnetRpc : mainnetRpc;
    try {
      const upstream = await transportFetch(targetRpc, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: reqId ?? 1,
          method,
          params: cleanParams,
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!upstream.ok) {
        stats.mixnet_errors += 1;
        return sendJson(res, 502, {
          jsonrpc: '2.0',
          id: reqId,
          error: { code: -32099, message: `Mixnet upstream HTTP ${upstream.status} (fail-closed, no direct fallback).` },
        });
      }
      const upstreamJson = await upstream.json();
      stats.requests_routed_via_mixnet += 1;
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: reqId,
        result: upstreamJson.result,
        ...(upstreamJson.error ? { error: upstreamJson.error } : {}),
      });
    } catch (err) {
      // Fail-closed: never retry over clearnet fetch!
      stats.mixnet_errors += 1;
      return sendJson(res, 503, {
        jsonrpc: '2.0',
        id: reqId,
        error: {
          code: -32099,
          message: `Mixnet transport error (fail-closed, no direct fallback): ${err?.message || String(err)}`,
        },
      });
    }
  };
}

export async function startAnonRpcProxy({
  host = '127.0.0.1',
  port = 8545,
  mainnetRpc = DEFAULT_MAINNET_RPC,
  testnetRpc = DEFAULT_TESTNET_RPC,
  timeoutMs = 30000,
} = {}) {
  const { mixFetch, setupMixTunnel } = await import('@nymproject/mix-fetch');

  const tunnelHosts = new Set(['127.0.0.1', 'localhost', '::1']);
  let setupDone = false;
  const stats = {
    requests_routed_via_mixnet: 0,
    blocked_mutating_requests: 0,
    mixnet_errors: 0,
    bypass_sockets: [],
  };

  const onSocket = ({ socket }) => {
    let sockHost;
    let recorded = false;
    socket.once('lookup', (_err, _addr, _fam, name) => {
      sockHost = name;
    });
    socket.on('connectionAttempt', (ip, sockPort) => {
      if (recorded) return;
      recorded = true;
      const target = sockHost ?? ip;
      if (!setupDone) {
        tunnelHosts.add(target);
      } else if (!tunnelHosts.has(target)) {
        stats.bypass_sockets.push(`${target}:${sockPort}`);
      }
    });
  };

  dc.subscribe('net.client.socket', onSocket);
  await setupMixTunnel();
  setupDone = true;

  const handler = createAnonRpcHandler({
    transportFetch: mixFetch,
    mainnetRpc,
    testnetRpc,
    timeoutMs,
    stats,
  });

  const server = http.createServer((req, res) => {
    handler(req, res).catch((err) => {
      sendJson(res, 500, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32603, message: err?.message || 'Internal proxy error' },
      });
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });

  const addr = server.address();
  console.error(`[anon-rpc] Listening on http://${host}:${addr.port} (BSC Mainnet: /, Testnet: /testnet, Status: /health)`);
  return {
    server,
    port: addr.port,
    close: () =>
      new Promise((resolve) => {
        dc.unsubscribe('net.client.socket', onSocket);
        server.close(() => resolve());
      }),
  };
}

# Architecture & Threat Model — `bsc-nym-anon-rpc`

## 1. Threat Model & Privacy Boundaries

### What `bsc-nym-anon-rpc` Protects
1. **Source IP Exposure to BSC RPC Providers**: All JSON-RPC calls (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getBalance`, `eth_call`) travel inside 3-hop Sphinx packets via `@nymproject/mix-fetch` and exit through a Nym IP Packet Router (IPR), decoupling client IP from queried EVM addresses.
2. **Traffic Timing & Packet-Size Analysis**: Sphinx packet padding and Poisson mixing delays across entry, mix, and exit layers obscure burst patterns from passive network observers.
3. **Silent Clearnet Fallback Leaks**: Both the probe and local `anon-rpc` proxy are strictly **fail-closed** (`BNB_SHIELD_FAIL_MODE=closed`). If the mixnet circuit fails, the proxy returns HTTP `503` with JSON-RPC error `-32099` and never retries over direct `fetch()`.
4. **Accidental Wallet Metadata Leaks**: `sanitizeRpcParams()` strips any `from` field from `eth_call` payloads and blocks signing/broadcast methods (`eth_sendRawTransaction`, `personal_sign`, `eth_accounts`) on the read-only privacy proxy.
5. **Client PII in Public Artifacts**: `sanitizeDirectIp()` never writes the user's real IP to `live_routing_report.json`; it stores only an RFC 5737 documentation mask (`203.0.113.0/24`) and a 16-hex-char SHA-256 prefix for unlinkable inequality checking (`direct_ip != mixnet_exit_ip`).

### Explicit Non-Goals & Residual Risks
- **Clearnet Tunnel Bootstrap**: To construct Sphinx packets, `@nymproject/mix-fetch` must first fetch node topology from `https://validator.nymtech.net` and establish an encrypted WebSocket carrier to `wss://<entry-gateway>:9001` during the `setup` phase. Both flows are explicitly classified as `clearnet` with justification in `outbound_flows`.
- **On-Chain / Calldata Visibility**: Read-only RPC payloads (`to`, `data`, target address) are visible to the Nym IPR exit and upstream BSC RPC node once decrypted, though unlinked from the user's source IP.

---

## 2. Bypass Detection Design (`net.client.socket`)

Using Node.js `node:diagnostics_channel` (`net.client.socket`, complete in Node `22.17.0+`, `24.2.0+`, and `25+`), the probe partitions execution into three sequential phases:
1. **`setup`**: Allows `setupMixTunnel()` to connect to `validator.nymtech.net:443` and the selected Nym gateway (`*:9001`), recording these hosts in `tunnel_hosts`.
2. **`app`**: Executes all `mixFetch` exit-IP and BSC RPC queries. Any TCP `connectionAttempt` to a non-tunnel host immediately triggers `bypass_detected = true` and `zero_direct_app_sockets = false`.
3. **`baseline`**: Runs *after* `app` completes so keep-alive pools from direct baseline requests cannot mask leaks during `app`.

---

## 3. Cryptographic & Policy Verification Pipeline

1. **Node Probe (`packages/nym-probe/src/probe.mjs`)** signs canonical JSON (`canonicalStringify(payload)`) using an ephemeral Ed25519 keypair.
2. **Python Auditor (`src/bsc_nym_auditor/routing_policy.py`)** independently recomputes SHA-256 over canonical JSON, verifies the Ed25519 signature via `cryptography`, enforces all 4 Nym Routing Report invariants, and validates BSC JSON-RPC hex/ABI responses (`eth_chainId` 56 / 97, monotonic `eth_blockNumber`, positive `eth_gasPrice`, hex `eth_getBalance` and `eth_call`).
3. **Static Dashboard (`src/bsc_nym_auditor/dashboard.py`)** escapes all dynamic strings (`html.escape(..., quote=True)`) and renders zero-CDN HTML5 artifacts (`docs/index.html`, `docs/routing-report.html`).

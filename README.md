# bsc-nym-anon-rpc

> **BNB Privacy Hackathon** ($65,000 USD Pool) — **Nym Network Track**: *Network Privacy for Wallets, Apps and Agents ($10,000 USD)*  
> **Live Dashboard**: https://wuge-xu.github.io/bsc-nym-anon-rpc/  
> **Routing Report Proof**: https://wuge-xu.github.io/bsc-nym-anon-rpc/routing-report.html

**`bsc-nym-anon-rpc`** is a fail-closed, metadata-shielded **BNB Smart Chain (BSC)** JSON-RPC proxy (`anon-rpc`), live Nym Mixnet probe, and cryptographic **Routing Report** auditor. It routes read-only wallet, dApp, and AI-agent BSC RPC calls (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getBalance`, `eth_call`) exclusively over Nym's 3-hop Sphinx mixnet via `@nymproject/mix-fetch` and proves zero clearnet leakage using `node:diagnostics_channel (net.client.socket)` plus offline Ed25519 attestation verification.

---

## Why This Matters (Threat Model)

Even when a BNB Chain user signs transactions locally or uses privacy-preserving on-chain protocols, **clearnet JSON-RPC queries leak critical metadata** to RPC providers and passive network observers:
- **IP-to-Address Correlation**: Polling `eth_getBalance` or `eth_call` links a wallet address directly to the user's or agent's IP address.
- **Timing & Behavioral Fingerprinting**: Wallet refresh bursts and agent RPC loops expose user activity windows.
- **Silent Fallback Leaks**: Standard proxy wrappers often fall back to direct `fetch()` when an anonymization layer stalls.

`bsc-nym-anon-rpc` prevents all three by enforcing **fail-closed mixnet-only transport**, **sender `from` stripping**, **mutating RPC blocking** in read-only proxy mode, and **socket-level leak detection**.

---

## Architecture

```text
Wallet / dApp / AI Agent
   │  JSON-RPC 2.0 (POST http://127.0.0.1:8545 or /testnet)
   ▼
packages/nym-probe/src/proxy.mjs  (anon-rpc local HTTP proxy)
   ├── Read-only allowlist & param sanitizer (strips `from`, blocks signing/tx)
   ├── Fail-closed guard (HTTP 503 JSON-RPC -32099 on mixnet error; ZERO direct fallback)
   └── node:diagnostics_channel ('net.client.socket') monitor
   │
   ▼  @nymproject/mix-fetch (3-hop Sphinx Mixnet + Poisson mixing)
Entry Gateway (wss://...:9001) ─▶ Mix Node 1 ─▶ Mix Node 2 ─▶ Mix Node 3 ─▶ Nym IPR
                                                                               │
                                                                               ▼
                                                   BSC Mainnet / Testnet JSON-RPC
```

---

## Verified Live Proof (`docs/live_routing_report.json`)

| Check | Live Result |
|---|---|
| `zero_direct_app_sockets` | `true` (`app_phase_sockets_total = 0`, `bypass_hosts = []`) |
| `direct_ip != mixnet_exit_ip` | `true` (`mixnet_exit_ip = 82.221.101.117`, `direct_ip_masked = 203.0.113.0/24`) |
| BSC Mainnet (`0x38` / 56) | Block `#139,860,853` (`0x8561b75`, `850.37 ms`), Gas `0.050 Gwei` (`659.71 ms`), BEP-20 USDT `totalSupply` (`1,067.6 ms`) |
| BSC Testnet (`0x61` / 97) | Chain ID `0x61` (`15,253.12 ms`) |
| Ed25519 Attestation | `VERIFIED` (`sha256: bcf6f5fc1649d40bc8715fea847be0702b54fc32204c46df2d1317e7350d0b77`) |

See [ROUTING_REPORT.md](ROUTING_REPORT.md) and [ARCHITECTURE.md](ARCHITECTURE.md) for full details.

---

## Quickstart

### 1. Install Dependencies
```bash
# Node.js >= 22.17.0 (for complete net.client.socket instrumentation)
npm install

# Python >= 3.10
python -m pip install -e ".[dev]"
```

### 2. Run Offline Unit Tests (16 Tests: 6 Node + 10 Python)
```bash
npm test
pytest tests -v
```

### 3. Run the Live Nym Mixnet Probe & Auditor
```bash
# Generate fresh signed Routing Report over live Nym Mixnet
node packages/nym-probe/src/cli.mjs probe --runs 1 --out docs/live_routing_report.json

# Verify Ed25519 signature, zero_direct_app_sockets, IP unlinkability, and BSC RPC integrity
python -m bsc_nym_auditor audit --report docs/live_routing_report.json

# Rebuild static HTML dashboard + ROUTING_REPORT.md
python -m bsc_nym_auditor build-dashboard --report docs/live_routing_report.json --docs-dir docs --md ROUTING_REPORT.md
```

### 4. Start the Local `anon-rpc` Privacy Proxy for Wallets / Agents
```bash
node packages/nym-probe/src/cli.mjs proxy --port 8545
# Mainnet RPC: http://127.0.0.1:8545
# Testnet RPC: http://127.0.0.1:8545/testnet
# Live Socket Audit: http://127.0.0.1:8545/routing-status
```

---

## Repository Layout

- `packages/nym-probe/` — Node.js `@nymproject/mix-fetch` probe, `anon-rpc` proxy, `net.client.socket` leak detector, and `node --test` suite.
- `src/bsc_nym_auditor/` — Python Keccak-256/ABI utilities, fail-closed Routing Report policy & Ed25519 verifier, and zero-dependency static HTML dashboard generator.
- `tests/` — Offline `pytest` unit test suite (`10` tests).
- `docs/` — Static GitHub Pages site (`index.html`, `routing-report.html`, `live_routing_report.json`, and `demo/` screenshots + 1080p MP4).
- `scripts/` — Playwright screenshot capture and 1080p demo video builder.

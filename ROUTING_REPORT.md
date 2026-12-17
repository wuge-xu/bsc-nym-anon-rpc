# Routing Report: Proof That Traffic Used the Nym Mixnet

> **Project**: `bsc-nym-anon-rpc` | **Track**: BNB Privacy Hackathon — Nym Network ($10,000 USD)
> **Generated At (UTC)**: `2026-12-17T10:55:41.776Z` | **Policy Verdict**: `PASS (FAIL-CLOSED)`

---

## 1. Executive Assertions

- **`zero_direct_app_sockets`**: `True` (`app_phase_sockets_total = 0`, `bypass_hosts = []`)
- **`direct_ip != mixnet_exit_ip`**: `True` (`mixnet_exit_ip = 82.221.101.117`, `direct_ip_masked = 203.0.113.0/24 (sanitized-per-nym-docs)`, `direct_ip_sha256_prefix = 71ba5dfefed7de64`)
- **Fail-Closed Policy Mode**: `closed` (no fallback to clearnet `fetch`)
- **Runtime & Transport**: Node.js `26.12.1` + `@nymproject/mix-fetch@3.1.2` (tunnel setup `15337.85 ms`)
- **Ed25519 Attestation**: `VERIFIED` (`payload_sha256 = bcf6f5fc1649d40bc8715fea847be0702b54fc32204c46df2d1317e7350d0b77`)

## 2. Outbound Flow Classification (Mixnet vs Clearnet)

| Flow | Destination | Route | Clearnet Justification |
|---|---|---|---|
| `bsc_mainnet_eth_chainId` | `https://bsc-dataseed.bnbchain.org` | `mixnet` | N/A (Sphinx 3-hop mixnet) |
| `bsc_mainnet_eth_blockNumber` | `https://bsc-dataseed.bnbchain.org` | `mixnet` | N/A (Sphinx 3-hop mixnet) |
| `bsc_mainnet_eth_gasPrice` | `https://bsc-dataseed.bnbchain.org` | `mixnet` | N/A (Sphinx 3-hop mixnet) |
| `bsc_mainnet_system_balance` | `https://bsc-dataseed.bnbchain.org` | `mixnet` | N/A (Sphinx 3-hop mixnet) |
| `bsc_mainnet_bep20_usdt_totalSupply` | `https://bsc-dataseed.bnbchain.org` | `mixnet` | N/A (Sphinx 3-hop mixnet) |
| `bsc_testnet_eth_chainId` | `https://data-seed-prebsc-1-s1.bnbchain.org:8545` | `mixnet` | N/A (Sphinx 3-hop mixnet) |
| `echo_source_ip_mixnet` | `https://api.ipify.org` | `mixnet` | N/A (Sphinx 3-hop mixnet) |
| `nym_api_topology_discovery` | `https://validator.nymtech.net` | `clearnet` | Tunnel bootstrap: mixnet client must download Nym node topology before Sphinx routing. |
| `nym_entry_gateway_websocket` | `wss://<entry-gateway>:9001` | `clearnet` | Tunnel carrier: encrypted WebSocket transport carrying Sphinx packets to entry gateway. |
| `latency_and_ip_baseline` | `https://api.ipify.org + BSC RPC` | `clearnet` | Explicit post-app baseline benchmark for routing-report latency and IP comparison. |

## 3. Direct vs Nym Mixnet BSC RPC Telemetry & Latency

| Flow | Chain | Method | Mixnet (ms) | Direct (ms) | Mixnet Result | Rule | Consistent |
|---|---|---|---:|---:|---|---|---|
| `bsc_mainnet_eth_chainId` | `bsc-mainnet` | `eth_chainId` | 7819.97 | 1525.7 | `0x38` | `exact_match` | `True` |
| `bsc_mainnet_eth_blockNumber` | `bsc-mainnet` | `eth_blockNumber` | 850.37 | 280.55 | `0x8561b75` | `monotonic_block_tip` | `True` |
| `bsc_mainnet_eth_gasPrice` | `bsc-mainnet` | `eth_gasPrice` | 659.71 | 277.68 | `0x2faf080` | `valid_hex_quantity_at_latest` | `True` |
| `bsc_mainnet_system_balance` | `bsc-mainnet` | `eth_getBalance` | 922.42 | 291.81 | `0xdf1ea7f32b3c39cc0` | `valid_hex_quantity_at_latest` | `True` |
| `bsc_mainnet_bep20_usdt_totalSupply` | `bsc-mainnet` | `eth_call` | 1067.6 | 296.52 | `0x000000000000000000000000` | `exact_match` | `True` |
| `bsc_testnet_eth_chainId` | `bsc-testnet` | `eth_chainId` | 15253.12 | 807.15 | `0x61` | `exact_match` | `True` |

## 4. `node:diagnostics_channel (net.client.socket)` Socket Audit

- **Allowlisted Setup Tunnel Hosts**: `validator.nymtech.net:443, nym-exit.ro-8.lunardao.net:9001`
- **App-Phase Non-Tunnel Sockets**: `0`
- **Detected Bypass Hosts**: `[]`
- **Noted Scope Limit**: Detects new TCP connection attempts on main thread after setup; tunnel hosts are allowlisted and baseline phase runs after app flows.

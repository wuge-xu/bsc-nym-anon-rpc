# BNB Privacy Hackathon Submission Draft (`HackQuest`)

> **Event**: BNB Privacy Hackathon ($65,000 USD Total Pool)  
> **Target Track**: **Nym — Network Privacy for Wallets, Apps and Agents** ($10,000 USD)  
> **HackQuest URL**: https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon  
> **Deadline**: `2027-01-15 23:59`

---

## 4 Core HackQuest Submission Links

1. **GitHub Repo**: `https://github.com/wuge-xu/bsc-nym-anon-rpc`
2. **Live App / Website URL**: `https://wuge-xu.github.io/bsc-nym-anon-rpc/` (Routing Report Proof: `https://wuge-xu.github.io/bsc-nym-anon-rpc/routing-report.html`)
3. **Demo Video**: `https://github.com/wuge-xu/bsc-nym-anon-rpc/blob/main/docs/demo/bsc-nym-anon-rpc-demo.mp4` (local file: `workspace/hackathon_mvps/bnb_privacy_hackathon/docs/demo/bsc-nym-anon-rpc-demo.mp4` — upload to YouTube/Loom or attach directly)
4. **X (Twitter) Post**: *(Draft below — publish from account & paste URL at submission)*

---

## Pre-Submit Verification Checklist

- [x] **Public GitHub Repo (`main`)**: `https://github.com/wuge-xu/bsc-nym-anon-rpc`
- [x] **GitHub Pages Live (`HTTP 200`)**: `https://wuge-xu.github.io/bsc-nym-anon-rpc/`
- [x] **Real Nym Mixnet Probe (`docs/live_routing_report.json` & `ROUTING_REPORT.md`)**:
  - `zero_direct_app_sockets`: `true` (`app_phase_sockets_total = 0`, `bypass_hosts = []`)
  - `direct_ip != mixnet_exit_ip`: `true` (`mixnet_exit_ip = 82.221.101.117`, `direct_ip_masked = 203.0.113.0/24`)
  - BSC Mainnet (`0x38` / block `#139,860,853`, gas `0.050 Gwei`, USDT `totalSupply`) & Testnet (`0x61`) all verified consistent (`6/6`)
  - Ed25519 attestation verified (`sha256: bcf6f5fc1649d40bc8715fea847be0702b54fc32204c46df2d1317e7350d0b77`)
- [x] **Offline Unit Tests**: `node --test` (`6/6` passing) + `pytest tests` (`10/10` passing) = `16/16` passing
- [x] **Playwright Chrome Screenshots**: `docs/demo/audit_dashboard.png`, `docs/demo/routing_report.png`
- [x] **1080p H.264/AAC Demo Video**: `docs/demo/bsc-nym-anon-rpc-demo.mp4`
- [x] **Zero-Secret / PII Leak Scan**: `python scripts/leak_guard.py` passed (`0` leaks)

---

## Copy-Paste HackQuest Project Fields

- **Project Name**: `bsc-nym-anon-rpc`
- **Tagline**: `Fail-closed Nym Mixnet anon-rpc proxy & cryptographic Routing Report auditor for BNB Smart Chain.`
- **Track**: `Nym — Network Privacy for Wallets, Apps and Agents`
- **Description**:
  > `bsc-nym-anon-rpc` eliminates RPC IP-to-wallet metadata correlation on BNB Smart Chain by routing read-only JSON-RPC queries (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getBalance`, `eth_call`) exclusively through Nym's 3-hop Sphinx Mixnet (`@nymproject/mix-fetch`). It ships a local fail-closed `anon-rpc` HTTP proxy for wallets, dApps, and AI agents (stripping `from` fields, blocking mutating RPCs, and returning `-32099` with zero clearnet fallback on transport errors), a `node:diagnostics_channel (net.client.socket)` leak detector proving `zero_direct_app_sockets: true` and `direct_ip != mixnet_exit_ip`, and a Python auditor that cryptographically verifies Ed25519-signed Routing Reports and renders a zero-dependency GitHub Pages dashboard.

---

## X (Twitter) English Post Draft

```text
Just shipped bsc-nym-anon-rpc for the @BNBCHAIN Privacy Hackathon (@nymproject $10k Network Privacy track)!

Wallets & AI agents leak IP + address metadata on every clearnet RPC call. Our fail-closed anon-rpc proxy routes BSC Mainnet/Testnet JSON-RPC over Nym's 3-hop Sphinx mixnet with:
- zero_direct_app_sockets: true (verified via Node net.client.socket)
- direct_ip != mixnet_exit_ip (RFC 5737 sanitized + SHA-256)
- Ed25519-signed Routing Reports & 16 offline unit tests

Live Dashboard: https://wuge-xu.github.io/bsc-nym-anon-rpc/
Repo: https://github.com/wuge-xu/bsc-nym-anon-rpc

#BNBChain #Nym #Privacy #Web3
```

"""Zero-dependency static HTML audit dashboard, Routing Report page, and Markdown generator."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .bsc_rpc import decode_uint256
from .routing_policy import PolicyReport


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _safe_json_embed(data: Any) -> str:
    """Serialize JSON safely for embedding inside a <script> block."""
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def write_routing_report_markdown(receipt: dict[str, Any], policy: PolicyReport, out_md: Path) -> None:
    """Write human-readable ROUTING_REPORT.md following Nym Routing Report standards."""
    payload = receipt.get("payload") or {}
    runtime = payload.get("runtime") or {}
    ip_chk = payload.get("source_ip_check") or {}
    bypass = payload.get("bypass_check") or {}
    lat = payload.get("latency_comparison") or {}
    att = receipt.get("attestation") or {}

    lines = [
        "# Routing Report: Proof That Traffic Used the Nym Mixnet",
        "",
        "> **Project**: `bsc-nym-anon-rpc` | **Track**: BNB Privacy Hackathon — Nym Network ($10,000 USD)",
        f"> **Generated At (UTC)**: `{payload.get('timestamp_utc', '-')}` | **Policy Verdict**: `{'PASS (FAIL-CLOSED)' if policy.passed else 'FAIL'}`",
        "",
        "---",
        "",
        "## 1. Executive Assertions",
        "",
        f"- **`zero_direct_app_sockets`**: `{bypass.get('zero_direct_app_sockets', False)}` (`app_phase_sockets_total = {bypass.get('app_phase_sockets_total', '-')}`, `bypass_hosts = {bypass.get('bypass_hosts', [])}`)",
        f"- **`direct_ip != mixnet_exit_ip`**: `{ip_chk.get('ips_differ', False)}` (`mixnet_exit_ip = {ip_chk.get('mixnet_exit_ip', '-')}`, `direct_ip_masked = {ip_chk.get('direct_ip_masked', '-')}`, `direct_ip_sha256_prefix = {ip_chk.get('direct_ip_sha256_prefix', '-')}`)",
        f"- **Fail-Closed Policy Mode**: `{runtime.get('fail_mode', 'closed')}` (no fallback to clearnet `fetch`)",
        f"- **Runtime & Transport**: Node.js `{runtime.get('node_version', '-')}` + `{runtime.get('mix_fetch_package', '-')}` (tunnel setup `{runtime.get('tunnel_setup_ms', '-')} ms`)",
        f"- **Ed25519 Attestation**: `{'VERIFIED' if policy.checks.get('ed25519_attestation_verified') else 'FAILED'}` (`payload_sha256 = {att.get('payload_sha256', '-')}`)",
        "",
        "## 2. Outbound Flow Classification (Mixnet vs Clearnet)",
        "",
        "| Flow | Destination | Route | Clearnet Justification |",
        "|---|---|---|---|",
    ]
    for item in payload.get("outbound_flows") or []:
        reason = item.get("reason_for_clearnet") or "N/A (Sphinx 3-hop mixnet)"
        lines.append(f"| `{item.get('flow', '-')}` | `{item.get('destination', '-')}` | `{item.get('route', '-')}` | {reason} |")

    lines.extend([
        "",
        "## 3. Direct vs Nym Mixnet BSC RPC Telemetry & Latency",
        "",
        "| Flow | Chain | Method | Mixnet (ms) | Direct (ms) | Mixnet Result | Rule | Consistent |",
        "|---|---|---|---:|---:|---|---|---|",
    ])
    for row in lat.get("flows") or []:
        lines.append(
            f"| `{row.get('flow', '-')}` | `{row.get('chain', '-')}` | `{row.get('method', '-')}` "
            f"| {row.get('mixnet_median_ms', '-')} | {row.get('direct_median_ms', '-')} "
            f"| `{str(row.get('mixnet_result', '-'))[:26]}` | `{row.get('consistency_rule', 'exact_match')}` | `{row.get('results_consistent', False)}` |"
        )

    lines.extend([
        "",
        "## 4. `node:diagnostics_channel (net.client.socket)` Socket Audit",
        "",
        f"- **Allowlisted Setup Tunnel Hosts**: `{', '.join(str(h) for h in (bypass.get('tunnel_hosts') or []))}`",
        f"- **App-Phase Non-Tunnel Sockets**: `{bypass.get('app_phase_sockets_total', '-')}`",
        f"- **Detected Bypass Hosts**: `{bypass.get('bypass_hosts', [])}`",
        f"- **Noted Scope Limit**: {bypass.get('limits_noted', '-')}",
        "",
    ])
    out_md.write_text("\n".join(lines), encoding="utf-8")


_BASE_CSS = """
    :root {
      --bg: #080d1a; --card: #10182d; --card2: #0c1324; --border: #233154;
      --text: #e6eeff; --muted: #94a3b8; --accent: #f0b90b; --nym: #5eead4;
      --ok: #34d399; --warn: #f87171;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at top right, #1a2444, var(--bg) 55%);
      color: var(--text); line-height: 1.55; padding: 24px;
    }
    .wrap { max-width: 1140px; margin: 0 auto; }
    .nav { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 20px; padding-bottom: 14px; border-bottom: 1px solid var(--border); }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 1.1rem; }
    .brand-dot { width: 10px; height: 10px; border-radius: 999px; background: var(--ok); box-shadow: 0 0 10px var(--ok); }
    .nav-links { display: flex; gap: 10px; flex-wrap: wrap; }
    .nav-links a {
      text-decoration: none; color: var(--text); border: 1px solid var(--border);
      background: var(--card); padding: 6px 12px; border-radius: 8px; font-size: 0.88rem; font-weight: 600;
    }
    .nav-links a.active { border-color: var(--accent); color: var(--accent); }
    .hero { margin-bottom: 22px; }
    h1 { margin: 0 0 6px 0; font-size: 1.85rem; letter-spacing: -0.02em; }
    h2 { margin: 0 0 12px 0; font-size: 1.15rem; color: #f8fafc; }
    .sub { color: var(--muted); font-size: 0.95rem; margin: 0; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 18px; }
    .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; margin-bottom: 18px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 18px; }
    .kpi-label { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.06em; }
    .kpi-val { font-size: 1.3rem; font-weight: 700; margin-top: 4px; color: var(--nym); word-break: break-word; }
    .kpi-val.bnb { color: var(--accent); }
    .kpi-val.ok { color: var(--ok); }
    .kpi-sub { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { padding: 10px 8px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; }
    .num { text-align: right; font-variant-numeric: tabular-nums; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.83rem; color: #cbd5e1; }
    code { word-break: break-all; }
    pre {
      background: var(--card2); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px; overflow-x: auto; margin: 8px 0 0 0; line-height: 1.45;
    }
    .pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; }
    .pill.ok { background: rgba(52,211,153,0.16); color: var(--ok); }
    .pill.warn { background: rgba(248,113,113,0.16); color: var(--warn); }
    .pill.mix { background: rgba(94,234,212,0.16); color: var(--nym); }
    .pill.clr { background: rgba(240,185,11,0.16); color: var(--accent); }
    .btn {
      background: #162340; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 6px 12px; font-size: 0.82rem; font-weight: 600; cursor: pointer;
    }
    .btn:hover { border-color: var(--nym); }
    .bar-track { background: #0a1020; border: 1px solid var(--border); border-radius: 6px; height: 10px; width: 100%; overflow: hidden; margin-top: 4px; }
    .bar-mix { background: linear-gradient(90deg, #14b8a6, #5eead4); height: 100%; }
    .bar-dir { background: #f0b90b; height: 100%; }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
    .tab-btn.active { border-color: var(--accent); color: var(--accent); }
"""


def render_index_html(receipt: dict[str, Any], policy: PolicyReport) -> str:
    """Render zero-dependency static HTML audit dashboard (docs/index.html)."""
    payload = receipt.get("payload") or {}
    runtime = payload.get("runtime") or {}
    ip_chk = payload.get("source_ip_check") or {}
    bypass = payload.get("bypass_check") or {}
    lat = payload.get("latency_comparison") or {}
    att = receipt.get("attestation") or {}
    flows = lat.get("flows") or []

    block_hex = next((f.get("mixnet_result") for f in flows if f.get("method") == "eth_blockNumber"), "0x0")
    block_num = f"{decode_uint256(str(block_hex)):,}" if str(block_hex).startswith("0x") else "-"
    usdt_hex = next((f.get("mixnet_result") for f in flows if "usdt" in str(f.get("flow", ""))), "0x0")
    usdt_val = f"{decode_uint256(str(usdt_hex)) / 1e18:,.0f} USDT" if str(usdt_hex).startswith("0x") else "-"

    zero_leak = bool(bypass.get("zero_direct_app_sockets", bypass.get("passed")))
    ips_differ = bool(ip_chk.get("ips_differ"))
    att_ok = bool(policy.checks.get("ed25519_attestation_verified"))

    flow_rows = []
    for f in flows:
        fname = str(f.get("flow") or "")
        summary = policy.rpc_summaries.get(fname, "-")
        cons_pill = '<span class="pill ok">PASS</span>' if f.get("results_consistent") else '<span class="pill warn">FAIL</span>'
        flow_rows.append(
            "<tr>"
            f"<td><code>{_esc(fname)}</code></td>"
            f"<td><code>{_esc(f.get('chain', '-'))}</code></td>"
            f"<td><code>{_esc(f.get('method', '-'))}</code></td>"
            f"<td class=\"num\">{_esc(f.get('mixnet_median_ms', '-'))} ms</td>"
            f"<td class=\"num\">{_esc(f.get('direct_median_ms', '-'))} ms</td>"
            f"<td><code>{_esc(summary)}</code></td>"
            f"<td>{cons_pill}</td>"
            "</tr>"
        )

    config_snippets = {
        "wallet": (
            "# 1. Start local fail-closed Nym Mixnet RPC proxy (127.0.0.1:8545)\n"
            "node packages/nym-probe/src/cli.mjs proxy --port 8545\n\n"
            "# 2. Add Custom Network in MetaMask / Rabby:\n"
            "#    Network Name : BNB Smart Chain (Nym Mixnet Private)\n"
            "#    RPC URL      : http://127.0.0.1:8545\n"
            "#    Chain ID     : 56   (or 97 with http://127.0.0.1:8545/testnet)\n"
            "#    Symbol       : BNB"
        ),
        "ethers": (
            "import { JsonRpcProvider } from 'ethers';\n\n"
            "// Queries route over 3-hop Nym Sphinx Mixnet via local anon-rpc proxy\n"
            "const provider = new JsonRpcProvider('http://127.0.0.1:8545');\n"
            "const chainId = await provider.send('eth_chainId', []); // 0x38\n"
            "const block = await provider.getBlockNumber();"
        ),
        "agent": (
            "curl -s http://127.0.0.1:8545 -X POST \\\n"
            "  -H 'content-type: application/json' \\\n"
            "  -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}'\n\n"
            "# Check zero-bypass live routing telemetry:\n"
            "curl -s http://127.0.0.1:8545/routing-status"
        ),
    }
    safe_snippets_json = _safe_json_embed(config_snippets)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>bsc-nym-anon-rpc — BNB Privacy Hackathon Audit Dashboard</title>
  <style>{_BASE_CSS}</style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <div class="brand"><span class="brand-dot"></span> bsc-nym-anon-rpc</div>
      <div class="nav-links">
        <a class="active" href="index.html">Audit Dashboard</a>
        <a href="routing-report.html">Routing Report Proof</a>
      </div>
    </nav>

    <section class="hero">
      <h1>BSC Nym Anon-RPC — Metadata-Shielded BNB Chain RPC</h1>
      <p class="sub">
        BNB Privacy Hackathon ($65k / Nym $10k Track) &bull; Fail-closed <code>@nymproject/mix-fetch</code> + <code>net.client.socket</code> leak guard &bull;
        Audited at <code>{_esc(payload.get('timestamp_utc', '-'))}</code>
      </p>
    </section>

    <section class="grid">
      <div class="card">
        <div class="kpi-label">Zero Direct App Sockets</div>
        <div class="kpi-val ok">{'TRUE (0 Leaks)' if zero_leak else 'FAILED'}</div>
        <div class="kpi-sub">app_phase_sockets_total = {_esc(bypass.get('app_phase_sockets_total', '-'))}</div>
      </div>
      <div class="card">
        <div class="kpi-label">IP Unlinkability</div>
        <div class="kpi-val">{'PASS (IPs Differ)' if ips_differ else 'FAIL'}</div>
        <div class="kpi-sub">Exit IP: <code>{_esc(ip_chk.get('mixnet_exit_ip', '-'))}</code></div>
      </div>
      <div class="card">
        <div class="kpi-label">BSC Mainnet Tip (Mixnet)</div>
        <div class="kpi-val bnb">#{_esc(block_num)}</div>
        <div class="kpi-sub">BEP-20 USDT Supply: {_esc(usdt_val)}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Ed25519 Receipt Proof</div>
        <div class="kpi-val ok">{'VERIFIED' if att_ok else 'FAILED'}</div>
        <div class="kpi-sub">sha256: <code>{_esc(str(att.get('payload_sha256', '-'))[:18])}...</code></div>
      </div>
    </section>

    <section class="two-col">
      <div class="card">
        <h2>Direct Clearnet vs Nym 3-Hop Sphinx Mixnet</h2>
        <table>
          <thead><tr><th>Dimension</th><th>Direct Clearnet</th><th>bsc-nym-anon-rpc (Mixnet)</th></tr></thead>
          <tbody>
            <tr><td>Observed Source IP</td><td><code>{_esc(ip_chk.get('direct_ip_masked', '-'))}</code><br/><span class="kpi-sub">sha256: <code>{_esc(ip_chk.get('direct_ip_sha256_prefix', '-'))}</code></span></td><td><code>{_esc(ip_chk.get('mixnet_exit_ip', '-'))}</code><br/><span class="pill ok">IPR Exit Node</span></td></tr>
            <tr><td>Transport Hops</td><td>1-hop TLS directly to RPC provider</td><td>Entry Gateway &rarr; 3-hop Sphinx Mixnet &rarr; Nym IPR</td></tr>
            <tr><td>RPC Metadata Shielding</td><td>RPC node logs IP + wallet address + timing</td><td>RPC node sees only Nym IPR exit IP; <code>from</code> stripped</td></tr>
            <tr><td>On Mixnet Failure</td><td>Plaintext IP exposure</td><td><span class="pill ok">Fail-Closed ({_esc(runtime.get('fail_mode', 'closed'))})</span> JSON-RPC <code>-32099</code></td></tr>
            <tr><td>Tunnel Setup Overhead</td><td>0 ms</td><td>{_esc(runtime.get('tunnel_setup_ms', '-'))} ms (1-time client init)</td></tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2>Threat Model &amp; Privacy Boundaries</h2>
        <table>
          <thead><tr><th>Layer</th><th>Status</th><th>Guarantee / Residual Scope</th></tr></thead>
          <tbody>
            <tr><td>IP-to-Wallet Correlation</td><td><span class="pill ok">Protected</span></td><td>BSC RPC endpoints cannot link home/VPS IP to queried addresses.</td></tr>
            <tr><td>Timing &amp; Packet Size Analysis</td><td><span class="pill ok">Protected</span></td><td>Fixed-size Sphinx packets + Poisson mix delays across 3 hops.</td></tr>
            <tr><td>Clearnet Fallback Leaks</td><td><span class="pill ok">Blocked</span></td><td><code>net.client.socket</code> proves 0 app sockets; proxy never falls back.</td></tr>
            <tr><td>Bootstrap Discovery</td><td><span class="pill clr">Documented</span></td><td>Initial topology fetch hits <code>validator.nymtech.net</code> before app queries.</td></tr>
            <tr><td>On-Chain Calldata</td><td><span class="pill clr">Read-Only</span></td><td><code>eth_getBalance</code> / <code>eth_call</code> target contracts/balances remain visible to exit/RPC.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>Live BNB Smart Chain Mainnet &amp; Testnet RPC Probe (Mixnet vs Direct)</h2>
      <table>
        <thead>
          <tr><th>Flow</th><th>Chain</th><th>Method</th><th class="num">Mixnet Median</th><th class="num">Direct Median</th><th>Decoded Chain State</th><th>Check</th></tr>
        </thead>
        <tbody>{''.join(flow_rows)}</tbody>
      </table>
    </section>

    <section class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
        <h2 style="margin:0;">Copyable BSC Privacy RPC Configuration Guide</h2>
        <button class="btn" id="copyCfgBtn" type="button">Copy Snippet</button>
      </div>
      <p class="sub" style="margin:6px 0 12px 0;">Point wallets, dApps, or AI agents to the local fail-closed <code>anon-rpc</code> proxy to route read-only BSC queries through the Nym Mixnet.</p>
      <div class="tabs">
        <button class="btn tab-btn active" data-tab="wallet" type="button">MetaMask / Rabby</button>
        <button class="btn tab-btn" data-tab="ethers" type="button">ethers.js v6</button>
        <button class="btn tab-btn" data-tab="agent" type="button">AI Agent / curl</button>
      </div>
      <pre id="cfgCode">{_esc(config_snippets['wallet'])}</pre>
    </section>
  </div>

  <script>
    const SNIPPETS = {safe_snippets_json};
    let currentTab = 'wallet';
    const pre = document.getElementById('cfgCode');
    document.querySelectorAll('.tab-btn').forEach((btn) => {{
      btn.addEventListener('click', () => {{
        document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        currentTab = btn.getAttribute('data-tab') || 'wallet';
        pre.textContent = SNIPPETS[currentTab] || '';
      }});
    }});
    document.getElementById('copyCfgBtn').addEventListener('click', async () => {{
      try {{
        await navigator.clipboard.writeText(pre.textContent || '');
        document.getElementById('copyCfgBtn').textContent = 'Copied!';
        setTimeout(() => {{ document.getElementById('copyCfgBtn').textContent = 'Copy Snippet'; }}, 1500);
      }} catch (_) {{}}
    }});
  </script>
</body>
</html>
"""


def render_routing_report_html(receipt: dict[str, Any], policy: PolicyReport) -> str:
    """Render dedicated Nym Routing Report verification page (docs/routing-report.html)."""
    payload = receipt.get("payload") or {}
    ip_chk = payload.get("source_ip_check") or {}
    bypass = payload.get("bypass_check") or {}
    lat = payload.get("latency_comparison") or {}
    att = receipt.get("attestation") or {}
    flows = lat.get("flows") or []

    max_ms = max([float(f.get("mixnet_median_ms") or 1.0) for f in flows] + [1.0])

    check_cards = []
    labels = {
        "outbound_flows_classified": "Outbound Flows Classified",
        "source_ip_differs_and_sanitized": "IP Differs & Sanitized",
        "zero_direct_app_sockets": "Zero Direct App Sockets",
        "latency_and_rpc_integrity_3_plus_flows": "Latency & RPC Integrity",
        "ed25519_attestation_verified": "Ed25519 Attestation",
    }
    for key, ok in policy.checks.items():
        badge = '<span class="pill ok">PASS</span>' if ok else '<span class="pill warn">FAIL</span>'
        check_cards.append(
            f'<div class="card" style="margin-bottom:0;"><div class="kpi-label">{_esc(labels.get(key, key))}</div>'
            f'<div style="margin-top:8px;">{badge}</div></div>'
        )

    outbound_rows = []
    for item in payload.get("outbound_flows") or []:
        route = str(item.get("route") or "")
        pill = '<span class="pill mix">MIXNET</span>' if route == "mixnet" else '<span class="pill clr">CLEARNET</span>'
        reason = item.get("reason_for_clearnet") or "Routed via 3-hop Sphinx Mixnet + IPR"
        outbound_rows.append(
            "<tr>"
            f"<td><code>{_esc(item.get('flow', '-'))}</code></td>"
            f"<td><code>{_esc(item.get('destination', '-'))}</code></td>"
            f"<td>{pill}</td>"
            f"<td>{_esc(reason)}</td>"
            "</tr>"
        )

    lat_bars = []
    for f in flows:
        mix_ms = float(f.get("mixnet_median_ms") or 0.0)
        dir_ms = float(f.get("direct_median_ms") or 0.0)
        mix_pct = min(100, max(3, int((mix_ms / max_ms) * 100)))
        dir_pct = min(100, max(2, int((dir_ms / max_ms) * 100)))
        lat_bars.append(
            "<tr>"
            f"<td><code>{_esc(f.get('flow', '-'))}</code></td>"
            f"<td style=\"width:38%;\"><div>Mixnet: <strong>{_esc(mix_ms)} ms</strong></div>"
            f"<div class=\"bar-track\"><div class=\"bar-mix\" style=\"width:{mix_pct}%\"></div></div>"
            f"<div style=\"margin-top:6px;\">Direct: <strong>{_esc(dir_ms)} ms</strong></div>"
            f"<div class=\"bar-track\"><div class=\"bar-dir\" style=\"width:{dir_pct}%\"></div></div></td>"
            f"<td><code>{_esc(f.get('mixnet_result', '-'))}</code></td>"
            f"<td><code>{_esc(f.get('consistency_rule', '-'))}</code></td>"
            "</tr>"
        )

    tunnel_hosts = ", ".join(str(h) for h in (bypass.get("tunnel_hosts") or [])) or "-"
    escaped_receipt_json = _esc(json.dumps(receipt, ensure_ascii=False, indent=2))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Routing Report Proof — bsc-nym-anon-rpc</title>
  <style>{_BASE_CSS}</style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <div class="brand"><span class="brand-dot"></span> bsc-nym-anon-rpc</div>
      <div class="nav-links">
        <a href="index.html">Audit Dashboard</a>
        <a class="active" href="routing-report.html">Routing Report Proof</a>
      </div>
    </nav>

    <section class="hero">
      <h1>Routing Report: Proof That Traffic Used the Nym Mixnet</h1>
      <p class="sub">
        Policy Verdict: <span class="pill {'ok' if policy.passed else 'warn'}">{'ALL CHECKS PASSED (FAIL-CLOSED)' if policy.passed else 'FAILED'}</span>
        &bull; Mechanism: <code>{_esc(bypass.get('mechanism', '-'))}</code>
        &bull; Schema: <code>{_esc(payload.get('schema_version', '-'))}</code>
      </p>
    </section>

    <section class="grid">{''.join(check_cards)}</section>

    <section class="two-col">
      <div class="card">
        <h2>Source IP &amp; Privacy Hygiene Proof</h2>
        <table>
          <tbody>
            <tr><th>Echo Service</th><td><code>{_esc(ip_chk.get('echo_service', '-'))}</code></td></tr>
            <tr><th>Mixnet Exit IP (IPR)</th><td><code>{_esc(ip_chk.get('mixnet_exit_ip', '-'))}</code></td></tr>
            <tr><th>Direct IP (Sanitized)</th><td><code>{_esc(ip_chk.get('direct_ip_masked', '-'))}</code></td></tr>
            <tr><th>Direct IP SHA-256 Prefix</th><td><code>{_esc(ip_chk.get('direct_ip_sha256_prefix', '-'))}</code></td></tr>
            <tr><th><code>direct_ip != mixnet_exit_ip</code></th><td><span class="pill ok">{_esc(ip_chk.get('ips_differ', False))}</span></td></tr>
          </tbody>
        </table>
      </div>
      <div class="card">
        <h2>Socket Monitor &amp; Ed25519 Attestation</h2>
        <table>
          <tbody>
            <tr><th><code>zero_direct_app_sockets</code></th><td><span class="pill ok">{_esc(bypass.get('zero_direct_app_sockets', False))}</span></td></tr>
            <tr><th>App-Phase Sockets</th><td><code>{_esc(bypass.get('app_phase_sockets_total', '-'))}</code></td></tr>
            <tr><th>Allowlisted Tunnel Hosts</th><td><code>{_esc(tunnel_hosts)}</code></td></tr>
            <tr><th>Ed25519 Public Key</th><td><code>{_esc(att.get('public_key_hex', '-'))}</code></td></tr>
            <tr><th>Payload SHA-256</th><td><code>{_esc(att.get('payload_sha256', '-'))}</code></td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>Outbound Flows Classification (Mixnet vs Clearnet)</h2>
      <table>
        <thead><tr><th>Flow</th><th>Destination</th><th>Route</th><th>Justification</th></tr></thead>
        <tbody>{''.join(outbound_rows)}</tbody>
      </table>
    </section>

    <section class="card">
      <h2>Latency Comparison (Sphinx 3-Hop Mixnet vs Direct Clearnet)</h2>
      <table>
        <thead><tr><th>Flow</th><th>Latency Profile</th><th>Mixnet RPC Result</th><th>Consistency Rule</th></tr></thead>
        <tbody>{''.join(lat_bars)}</tbody>
      </table>
    </section>

    <section class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
        <h2 style="margin:0;">Signed Live Routing Report JSON</h2>
        <button class="btn" id="copyJsonBtn" type="button">Copy JSON</button>
      </div>
      <pre id="rawJson">{escaped_receipt_json}</pre>
    </section>
  </div>

  <script>
    document.getElementById('copyJsonBtn').addEventListener('click', async () => {{
      const txt = document.getElementById('rawJson').textContent || '';
      try {{
        await navigator.clipboard.writeText(txt);
        document.getElementById('copyJsonBtn').textContent = 'Copied!';
        setTimeout(() => {{ document.getElementById('copyJsonBtn').textContent = 'Copy JSON'; }}, 1500);
      }} catch (_) {{}}
    }});
  </script>
</body>
</html>
"""

"""Offline unit tests for bsc_nym_auditor (policy, Ed25519 attestation, RPC integrity, XSS-safe dashboard)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bsc_nym_auditor.bsc_rpc import (
    build_signed_privacy_intent,
    decode_uint256,
    encode_balance_of,
    encode_total_supply,
    function_selector,
    keccak256,
    validate_rpc_result,
)
from bsc_nym_auditor.cli import main as cli_main
from bsc_nym_auditor.dashboard import render_index_html, render_routing_report_html
from bsc_nym_auditor.routing_policy import audit_receipt, canonical_json_dumps


def _make_signed_receipt() -> dict:
    payload = {
        "schema_version": "nym-bsc-routing-v2",
        "project": "bsc-nym-anon-rpc",
        "timestamp_utc": "2026-12-17T10:55:00.000Z",
        "runtime": {
            "node_version": "26.12.1",
            "mix_fetch_package": "@nymproject/mix-fetch@3.1.2",
            "fail_mode": "closed",
            "tunnel_setup_ms": 12000.0,
            "zero_direct_app_sockets": True,
        },
        "outbound_flows": [
            {"flow": "bsc_mainnet_eth_chainId", "destination": "https://bsc-dataseed.bnbchain.org", "route": "mixnet", "reason_for_clearnet": None},
            {"flow": "bsc_mainnet_eth_blockNumber", "destination": "https://bsc-dataseed.bnbchain.org", "route": "mixnet", "reason_for_clearnet": None},
            {"flow": "bsc_testnet_eth_chainId", "destination": "https://data-seed-prebsc-1-s1.bnbchain.org:8545", "route": "mixnet", "reason_for_clearnet": None},
            {"flow": "nym_api_topology_discovery", "destination": "https://validator.nymtech.net", "route": "clearnet", "reason_for_clearnet": "Bootstrap topology fetch"},
        ],
        "source_ip_check": {
            "echo_service": "https://api.ipify.org",
            "mixnet_exit_ip": "82.221.101.117",
            "direct_ip_masked": "203.0.113.0/24 (sanitized-per-nym-docs)",
            "direct_ip_sha256_prefix": "71ba5dfefed7de64",
            "ips_differ": True,
            "passed": True,
        },
        "bypass_check": {
            "mechanism": "node:diagnostics_channel (net.client.socket)",
            "node_supported": True,
            "tunnel_hosts": ["validator.nymtech.net:443", "nym-exit.ro-8.lunardao.net:9001"],
            "app_phase_sockets_total": 0,
            "bypass_hosts": [],
            "bypass_detected": False,
            "zero_direct_app_sockets": True,
            "passed": True,
        },
        "latency_comparison": {
            "runs_per_flow": 1,
            "tunnel_setup_ms": 12000.0,
            "flows": [
                {
                    "flow": "bsc_mainnet_eth_chainId",
                    "chain": "bsc-mainnet",
                    "method": "eth_chainId",
                    "mixnet_median_ms": 1100.0,
                    "direct_median_ms": 200.0,
                    "mixnet_result": "0x38",
                    "direct_result": "0x38",
                    "consistency_rule": "exact_match",
                    "results_consistent": True,
                },
                {
                    "flow": "bsc_mainnet_eth_blockNumber",
                    "chain": "bsc-mainnet",
                    "method": "eth_blockNumber",
                    "mixnet_median_ms": 850.0,
                    "direct_median_ms": 180.0,
                    "mixnet_result": "0x8561b75",
                    "direct_result": "0x8561ba3",
                    "consistency_rule": "monotonic_block_tip",
                    "results_consistent": True,
                },
                {
                    "flow": "bsc_testnet_eth_chainId",
                    "chain": "bsc-testnet",
                    "method": "eth_chainId",
                    "mixnet_median_ms": 1400.0,
                    "direct_median_ms": 220.0,
                    "mixnet_result": "0x61",
                    "direct_result": "0x61",
                    "consistency_rule": "exact_match",
                    "results_consistent": True,
                },
            ],
        },
    }
    sk = Ed25519PrivateKey.generate()
    pub_hex = sk.public_key().public_bytes_raw().hex()
    canonical = canonical_json_dumps(payload).encode("utf-8")
    import hashlib

    sha = hashlib.sha256(canonical).hexdigest()
    sig_hex = sk.sign(canonical).hex()
    return {
        "payload": payload,
        "attestation": {
            "algorithm": "Ed25519",
            "public_key_hex": pub_hex,
            "payload_sha256": sha,
            "signature_hex": sig_hex,
        },
    }


def test_keccak256_and_erc20_abi_selectors() -> None:
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert function_selector("totalSupply()") == "0x18160ddd"
    assert encode_total_supply() == "0x18160ddd"
    calldata = encode_balance_of("0x0000000000000000000000000000000000001000")
    assert calldata.startswith("0x70a08231") and len(calldata) == 74
    assert decode_uint256("0x38") == 56


def test_signed_privacy_intent_uses_ephemeral_secp256k1_key() -> None:
    intent = build_signed_privacy_intent(
        chain_id=56,
        rpc_target="https://bsc-dataseed.bnbchain.org",
        method="eth_blockNumber",
        mixnet_only=True,
        nonce=42,
    )
    assert intent.digest_hex.startswith("0x") and len(intent.digest_hex) == 66
    assert intent.public_key_hex.startswith("0x04") and len(intent.public_key_hex) == 132
    assert intent.signature_der_hex.startswith("0x30")


def test_validate_rpc_result_checks_bsc_chain_ids_and_hex_quantities() -> None:
    assert validate_rpc_result("eth_chainId", "0x38", "bsc-mainnet")[0] is True
    assert validate_rpc_result("eth_chainId", "0x61", "bsc-mainnet")[0] is False
    assert validate_rpc_result("eth_chainId", "0x61", "bsc-testnet")[0] is True
    assert validate_rpc_result("eth_blockNumber", "0x8561b75", "bsc-mainnet")[0] is True
    assert validate_rpc_result("eth_blockNumber", "0x0", "bsc-mainnet")[0] is False
    assert validate_rpc_result("eth_gasPrice", "0x2faf080", "bsc-mainnet")[0] is True
    assert validate_rpc_result("eth_getBalance", "0xde229ff", "bsc-mainnet")[0] is True
    assert validate_rpc_result("eth_call", "0x00000000000000000000000000000000000000001dada59c", "bsc-mainnet")[0] is True


def test_audit_receipt_passes_valid_signed_report() -> None:
    receipt = _make_signed_receipt()
    report = audit_receipt(receipt)
    assert report.passed is True
    assert report.violations == []
    assert all(report.checks.values())


def test_audit_receipt_rejects_tampered_payload_signature() -> None:
    receipt = _make_signed_receipt()
    receipt["payload"]["source_ip_check"]["mixnet_exit_ip"] = "1.1.1.1"
    report = audit_receipt(receipt)
    assert report.passed is False
    assert report.checks["ed25519_attestation_verified"] is False


def test_audit_receipt_rejects_direct_socket_bypass() -> None:
    receipt = _make_signed_receipt()
    receipt["payload"]["bypass_check"]["bypass_hosts"] = ["bsc-dataseed.bnbchain.org:443"]
    receipt["payload"]["bypass_check"]["bypass_detected"] = True
    receipt["payload"]["bypass_check"]["zero_direct_app_sockets"] = False
    receipt["payload"]["bypass_check"]["passed"] = False
    report = audit_receipt(receipt)
    assert report.passed is False
    assert report.checks["zero_direct_app_sockets"] is False


def test_audit_receipt_rejects_raw_client_ip_pii_leak() -> None:
    receipt = _make_signed_receipt()
    receipt["payload"]["source_ip_check"]["direct_ip"] = "8.8.8.8"
    report = audit_receipt(receipt)
    assert report.passed is False
    assert report.checks["source_ip_differs_and_sanitized"] is False


def test_audit_receipt_rejects_unjustified_clearnet_flow() -> None:
    receipt = _make_signed_receipt()
    receipt["payload"]["outbound_flows"].append(
        {"flow": "telemetry_ping", "destination": "https://example.com", "route": "clearnet", "reason_for_clearnet": ""}
    )
    report = audit_receipt(receipt)
    assert report.passed is False
    assert report.checks["outbound_flows_classified"] is False


def test_dashboard_html_escapes_xss_payloads_and_script_tags() -> None:
    receipt = _make_signed_receipt()
    receipt["payload"]["bypass_check"]["tunnel_hosts"].append("<script>alert(1)</script>")
    receipt["payload"]["outbound_flows"][0]["destination"] = 'https://evil.test/"<img src=x onerror=alert(1)>'
    report = audit_receipt(receipt)
    idx_html = render_index_html(receipt, report)
    rep_html = render_routing_report_html(receipt, report)

    assert "<script>alert(1)</script>" not in idx_html
    assert "<script>alert(1)</script>" not in rep_html
    assert "<img src=x onerror=alert(1)>" not in rep_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rep_html


def test_cli_audit_and_build_dashboard_end_to_end(tmp_path: Path) -> None:
    receipt = _make_signed_receipt()
    report_file = tmp_path / "live_routing_report.json"
    report_file.write_text(json.dumps(receipt), encoding="utf-8")
    docs_dir = tmp_path / "docs"
    md_file = tmp_path / "ROUTING_REPORT.md"

    rc_audit = cli_main(["audit", "--report", str(report_file)])
    assert rc_audit == 0

    rc_dash = cli_main(
        ["build-dashboard", "--report", str(report_file), "--docs-dir", str(docs_dir), "--md", str(md_file)]
    )
    assert rc_dash == 0
    assert (docs_dir / "index.html").is_file()
    assert (docs_dir / "routing-report.html").is_file()
    assert md_file.is_file()
    assert "zero_direct_app_sockets" in md_file.read_text(encoding="utf-8")

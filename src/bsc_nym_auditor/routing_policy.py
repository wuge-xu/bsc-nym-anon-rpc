"""Fail-closed Nym Routing Report policy engine, Ed25519 verifier, and privacy-hygiene validator."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .bsc_rpc import validate_rpc_result

_DOC_IP_PREFIXES = ("203.0.113.", "198.51.100.", "192.0.2.", "2001:db8:")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass(frozen=True)
class PolicyReport:
    passed: bool
    fail_mode: str
    checks: dict[str, bool]
    violations: list[str]
    rpc_summaries: dict[str, str]


def canonical_json_dumps(value: Any) -> str:
    """Serialize JSON identically to JavaScript canonicalStringify()."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _is_valid_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)


def _contains_non_doc_ip(text: str) -> bool:
    for match in _IPV4_RE.findall(text):
        if any(match.startswith(prefix) for prefix in _DOC_IP_PREFIXES):
            continue
        try:
            ipaddress.ip_address(match)
            return True
        except ValueError:
            continue
    return False


def verify_ed25519_attestation(receipt: dict[str, Any]) -> tuple[bool, str]:
    """Cryptographically verify the Ed25519 signature over the canonical Routing Report payload."""
    payload = receipt.get("payload")
    att = receipt.get("attestation")
    if not isinstance(payload, dict) or not isinstance(att, dict):
        return False, "Missing payload or attestation object."

    if att.get("algorithm") != "Ed25519":
        return False, f"Unsupported attestation algorithm '{att.get('algorithm')}'."

    pub_hex = str(att.get("public_key_hex") or "")
    sig_hex = str(att.get("signature_hex") or "")
    sha_hex = str(att.get("payload_sha256") or "")

    canonical = canonical_json_dumps(payload).encode("utf-8")
    computed_sha = hashlib.sha256(canonical).hexdigest()
    if computed_sha != sha_hex:
        return False, f"Payload SHA-256 mismatch (computed {computed_sha[:12]} != attested {sha_hex[:12]})."

    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(sig_hex), canonical)
    except (ValueError, InvalidSignature) as exc:
        return False, f"Invalid Ed25519 signature: {exc}"

    return True, f"Ed25519 verified (sha256:{computed_sha[:16]}...)"


def validate_routing_payload(payload: dict[str, Any], fail_mode: str = "closed") -> PolicyReport:
    """Validate all required Nym Routing Report sections and BSC RPC integrity."""
    violations: list[str] = []
    rpc_summaries: dict[str, str] = {}

    # 1. Outbound flows classification
    flows = payload.get("outbound_flows")
    flows_ok = isinstance(flows, list) and len(flows) >= 4
    if not flows_ok:
        violations.append("outbound_flows must list >= 4 classified network flows.")
    else:
        has_mixnet = False
        for item in flows:
            if not isinstance(item, dict):
                flows_ok = False
                violations.append("outbound_flows entries must be objects.")
                continue
            route = item.get("route")
            if route == "mixnet":
                has_mixnet = True
            elif route == "clearnet":
                reason = str(item.get("reason_for_clearnet") or "").strip()
                if not reason:
                    flows_ok = False
                    violations.append(f"Clearnet flow '{item.get('flow')}' is missing reason_for_clearnet.")
            else:
                flows_ok = False
                violations.append(f"Flow '{item.get('flow')}' has invalid route '{route}'.")
        if not has_mixnet:
            flows_ok = False
            violations.append("At least one outbound flow must route over mixnet.")

    # 2. Source IP check & privacy hygiene (direct_ip != mixnet_exit_ip, zero raw PII)
    ip_check = payload.get("source_ip_check") or {}
    ip_ok = True
    mix_ip = str(ip_check.get("mixnet_exit_ip") or "")
    masked = str(ip_check.get("direct_ip_masked") or "")
    if not _is_valid_public_ip(mix_ip):
        ip_ok = False
        violations.append(f"mixnet_exit_ip '{mix_ip}' is not a valid public IP.")
    if not ip_check.get("ips_differ") or not ip_check.get("passed"):
        ip_ok = False
        violations.append("source_ip_check must confirm mixnet exit IP differs from direct IP.")
    if "direct_ip" in ip_check or _contains_non_doc_ip(masked):
        ip_ok = False
        violations.append("PII hygiene violation: raw client IP must not be stored in source_ip_check.")

    # 3. Bypass check (zero_direct_app_sockets via net.client.socket)
    bypass = payload.get("bypass_check") or {}
    bypass_ok = True
    if not bypass.get("node_supported"):
        bypass_ok = False
        violations.append("Runtime does not support full net.client.socket bypass detection.")
    if bypass.get("bypass_detected") or bypass.get("bypass_hosts"):
        bypass_ok = False
        violations.append(f"Direct routing bypass detected: {bypass.get('bypass_hosts')}")
    if not bypass.get("passed"):
        bypass_ok = False
        violations.append("bypass_check.passed must be true.")
    if "zero_direct_app_sockets" in bypass and not bypass.get("zero_direct_app_sockets"):
        bypass_ok = False
        violations.append("bypass_check.zero_direct_app_sockets must be true.")
    tunnel_hosts = bypass.get("tunnel_hosts") or []
    if not any("validator.nymtech.net" in str(h) for h in tunnel_hosts):
        bypass_ok = False
        violations.append("tunnel_hosts must include Nym topology bootstrap host validator.nymtech.net.")

    # 4. Latency & BSC JSON-RPC integrity across >= 3 flows
    latency = payload.get("latency_comparison") or {}
    lat_flows = latency.get("flows") or []
    latency_ok = isinstance(lat_flows, list) and len(lat_flows) >= 3
    if not latency_ok:
        violations.append("latency_comparison.flows must benchmark at least 3 real flows.")
    else:
        for row in lat_flows:
            if not isinstance(row, dict):
                latency_ok = False
                violations.append("Latency row must be an object.")
                continue
            flow_name = str(row.get("flow") or "unknown")
            mix_ms = row.get("mixnet_median_ms", 0)
            dir_ms = row.get("direct_median_ms", 0)
            if not (isinstance(mix_ms, (int, float)) and mix_ms > 0 and isinstance(dir_ms, (int, float)) and dir_ms > 0):
                latency_ok = False
                violations.append(f"Flow '{flow_name}' has non-positive latency measurements.")
            if not row.get("results_consistent"):
                latency_ok = False
                violations.append(f"Flow '{flow_name}' mixnet RPC result failed consistency check.")
            rpc_ok, summary = validate_rpc_result(
                str(row.get("method") or ""),
                row.get("mixnet_result"),
                row.get("chain"),
            )
            rpc_summaries[flow_name] = summary
            if not rpc_ok:
                latency_ok = False
                violations.append(f"Flow '{flow_name}' invalid RPC result: {summary}")

    checks = {
        "outbound_flows_classified": flows_ok,
        "source_ip_differs_and_sanitized": ip_ok,
        "zero_direct_app_sockets": bypass_ok,
        "latency_and_rpc_integrity_3_plus_flows": latency_ok,
    }
    passed = all(checks.values()) if fail_mode == "closed" else (ip_ok and latency_ok)
    return PolicyReport(
        passed=passed,
        fail_mode=fail_mode,
        checks=checks,
        violations=violations,
        rpc_summaries=rpc_summaries,
    )


def audit_receipt(receipt: dict[str, Any], fail_mode: str = "closed") -> PolicyReport:
    """Validate both Ed25519 cryptographic attestation and Routing Report policy."""
    payload = receipt.get("payload") if "payload" in receipt else receipt
    if not isinstance(payload, dict):
        return PolicyReport(
            passed=False,
            fail_mode=fail_mode,
            checks={"ed25519_attestation_verified": False},
            violations=["Receipt payload must be a JSON object."],
            rpc_summaries={},
        )

    policy = validate_routing_payload(payload, fail_mode=fail_mode)
    att_ok, att_msg = verify_ed25519_attestation(receipt)
    checks = {**policy.checks, "ed25519_attestation_verified": att_ok}
    violations = list(policy.violations)
    if not att_ok:
        violations.append(att_msg)
    passed = all(checks.values()) if fail_mode == "closed" else (policy.passed and att_ok)
    return PolicyReport(
        passed=passed,
        fail_mode=fail_mode,
        checks=checks,
        violations=violations,
        rpc_summaries=policy.rpc_summaries,
    )

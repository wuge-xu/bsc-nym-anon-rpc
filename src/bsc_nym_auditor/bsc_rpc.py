"""BNB Smart Chain JSON-RPC utilities, Keccak-256 ABI helpers, and response integrity checks."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

BSC_MAINNET_RPC = os.environ.get("BSC_MAINNET_RPC", "https://bsc-dataseed.bnbchain.org")
BSC_TESTNET_RPC = os.environ.get("BSC_TESTNET_RPC", "https://data-seed-prebsc-1-s1.bnbchain.org:8545")

BSC_USDT_CONTRACT = "0x55d398326f99059fF775485246999027B3197955"
BSC_SYSTEM_REWARD_CONTRACT = "0x0000000000000000000000000000000000001000"

_HEX_QTY_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_HEX_DATA_RE = re.compile(r"^0x[0-9a-fA-F]{2,}$")

_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    for rc in _KECCAK_RC:
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl64(state[x][y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum-compatible Keccak-256 digest (32 bytes)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i % 5][i // 5].to_bytes(8, "little"))
    return bytes(out)


def function_selector(signature: str) -> str:
    """Return 4-byte 0x-prefixed ABI function selector for a Solidity signature."""
    return "0x" + keccak256(signature.encode("utf-8"))[:4].hex()


def encode_total_supply() -> str:
    """ABI calldata for BEP-20 totalSupply()."""
    return function_selector("totalSupply()")


def encode_balance_of(address: str) -> str:
    """ABI calldata for BEP-20 balanceOf(address)."""
    clean = address.lower().removeprefix("0x")
    if len(clean) != 40 or any(c not in "0123456789abcdef" for c in clean):
        raise ValueError(f"Invalid EVM address: {address}")
    return function_selector("balanceOf(address)") + clean.rjust(64, "0")


def decode_uint256(hex_value: str) -> int:
    """Decode an EVM 0x-prefixed hex quantity or ABI uint256 word into int."""
    clean = hex_value.strip().lower().removeprefix("0x")
    if not clean:
        return 0
    return int(clean, 16)


def validate_rpc_result(method: str, result: Any, chain: str | None = None) -> tuple[bool, str]:
    """Validate structural and chain-specific integrity of a BSC JSON-RPC result."""
    if not isinstance(result, str):
        return False, f"{method}: expected hex string result, got {type(result).__name__}"

    if method == "eth_chainId":
        if not _HEX_QTY_RE.match(result):
            return False, f"eth_chainId invalid hex '{result}'"
        cid = decode_uint256(result)
        if chain == "bsc-mainnet" and cid != 56:
            return False, f"bsc-mainnet eth_chainId expected 56 (0x38), got {cid} ({result})"
        if chain == "bsc-testnet" and cid != 97:
            return False, f"bsc-testnet eth_chainId expected 97 (0x61), got {cid} ({result})"
        return True, f"chain_id={cid}"

    if method == "eth_blockNumber":
        if not _HEX_QTY_RE.match(result) or decode_uint256(result) <= 0:
            return False, f"eth_blockNumber must be positive hex quantity, got '{result}'"
        return True, f"block={decode_uint256(result):,}"

    if method == "eth_gasPrice":
        if not _HEX_QTY_RE.match(result) or decode_uint256(result) <= 0:
            return False, f"eth_gasPrice must be positive hex quantity, got '{result}'"
        gwei = decode_uint256(result) / 1e9
        return True, f"{gwei:.3f} Gwei"

    if method == "eth_getBalance":
        if not _HEX_QTY_RE.match(result):
            return False, f"eth_getBalance must be hex quantity, got '{result}'"
        bnb = decode_uint256(result) / 1e18
        return True, f"{bnb:,.4f} BNB"

    if method == "eth_call":
        if not _HEX_DATA_RE.match(result):
            return False, f"eth_call must return non-empty 0x hex bytes, got '{result}'"
        val = decode_uint256(result)
        return True, f"uint256={val:,}"

    return bool(_HEX_QTY_RE.match(result)), "hex_ok"


@dataclass(frozen=True)
class SignedPrivacyIntent:
    """Signed EIP-712-domain BNB Chain RPC privacy intent for audit trails."""

    chain_id: int
    rpc_target: str
    method: str
    mixnet_only: bool
    nonce: int
    digest_hex: str
    signature_der_hex: str
    public_key_hex: str


def build_signed_privacy_intent(
    *,
    chain_id: int,
    rpc_target: str,
    method: str,
    mixnet_only: bool = True,
    nonce: int = 1,
    private_key: ec.EllipticCurvePrivateKey | None = None,
) -> SignedPrivacyIntent:
    """Construct and secp256k1-sign a canonical BNB Chain RPC privacy intent."""
    sk = private_key or ec.generate_private_key(ec.SECP256K1())
    payload = {
        "domain": "bsc-nym-anon-rpc.eip712.v1",
        "chain_id": chain_id,
        "rpc_target": rpc_target,
        "method": method,
        "mixnet_only": mixnet_only,
        "nonce": nonce,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = keccak256(encoded)
    sig_der = sk.sign(digest, ec.ECDSA(hashes.SHA256()))
    pub_bytes = sk.public_key().public_numbers()
    pub_hex = "04" + pub_bytes.x.to_bytes(32, "big").hex() + pub_bytes.y.to_bytes(32, "big").hex()
    return SignedPrivacyIntent(
        chain_id=chain_id,
        rpc_target=rpc_target,
        method=method,
        mixnet_only=mixnet_only,
        nonce=nonce,
        digest_hex="0x" + digest.hex(),
        signature_der_hex="0x" + sig_der.hex(),
        public_key_hex="0x" + pub_hex,
    )


def rpc_call(
    client: httpx.Client,
    url: str,
    method: str,
    params: list[Any] | None = None,
    req_id: int = 1,
) -> tuple[Any, float]:
    """Perform a JSON-RPC 2.0 call and return (result, latency_ms)."""
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or []}
    t0 = time.perf_counter()
    resp = client.post(url, json=payload)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    resp.raise_for_status()
    data = resp.json()
    if "error" in data and data["error"] is not None:
        raise RuntimeError(f"JSON-RPC error from {url} ({method}): {data['error']}")
    return data.get("result"), latency_ms

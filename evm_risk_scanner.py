#!/usr/bin/env python3
"""EVM contract risk scanner.

Reads a contract's bytecode and EIP-1967 proxy storage slots over a public
JSON-RPC endpoint and reports owner powers that commonly matter to token
holders: minting, pausing, blacklisting, fee changes, withdrawals and
upgradeability.

Stdlib only. No API key, no wallet, read-only RPC calls.

This is a first-pass triage tool, not an audit. Selector detection looks for
PUSH4 opcodes in the deployed bytecode; a function can exist under a
different signature, be reached through a fallback/delegatecall, or be
guarded in ways bytecode alone cannot show.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request

# --------------------------------------------------------------------------
# Keccak-256 (Ethereum flavour, not NIST SHA3-256), pure Python.
# --------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_RHO = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
]
_PI = [
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
]


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[_PI[x + 5 * y]] = _rotl(state[x + 5 * y], _RHO[x + 5 * y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = (
                    b[x + 5 * y]
                    ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                ) & _MASK64
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Keccak-256 as used by Ethereum (rate 1088, suffix 0x01)."""
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f1600(state)
    out = bytearray()
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) < 32:
            _keccak_f1600(state)
    return bytes(out[:32])


def selector(signature: str) -> bytes:
    """4-byte function selector for a canonical signature."""
    return keccak256(signature.encode())[:4]


# --------------------------------------------------------------------------
# What we look for
# --------------------------------------------------------------------------

# signature -> (category, why it matters, weight)
WATCHED_FUNCTIONS: dict[str, tuple[str, str, int]] = {
    "mint(address,uint256)": ("mint", "owner can create new supply", 3),
    "mint(uint256)": ("mint", "owner can create new supply", 3),
    "mint()": ("mint", "owner can create new supply", 2),
    "pause()": ("pause", "transfers can be frozen", 2),
    "unpause()": ("pause", "contract has a pause switch", 1),
    "blacklist(address)": ("blacklist", "wallets can be blacklisted", 3),
    "addBlackList(address)": ("blacklist", "wallets can be blacklisted", 3),
    "setBlacklist(address,bool)": ("blacklist", "wallets can be blacklisted", 3),
    "setFee(uint256)": ("fee", "trading fee can be changed", 2),
    "setFees(uint256,uint256)": ("fee", "trading fees can be changed", 2),
    "setTaxFeePercent(uint256)": ("fee", "tax fee can be changed", 2),
    "withdraw()": ("withdraw", "contract funds can be withdrawn", 2),
    "withdraw(uint256)": ("withdraw", "contract funds can be withdrawn", 2),
    "withdrawETH()": ("withdraw", "contract ETH/BNB can be withdrawn", 2),
    "upgradeTo(address)": ("upgrade", "implementation can be replaced (UUPS)", 3),
    "upgradeToAndCall(address,bytes)": ("upgrade", "implementation can be replaced (UUPS)", 3),
    "transferOwnership(address)": ("ownership", "ownership is transferable, not renounced", 1),
    "renounceOwnership()": ("ownership", "ownership can be renounced", 0),
    "owner()": ("ownership", "contract has an owner", 0),
    "setMaxTxAmount(uint256)": ("limits", "max transaction size can be changed", 1),
    "setTradingEnabled(bool)": ("trading", "trading can be switched on/off", 2),
    "enableTrading()": ("trading", "trading starts disabled until owner enables it", 1),
}

# EIP-1967 storage slots
EIP1967_IMPLEMENTATION = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1967_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"

DEFAULT_RPC = "https://bsc-dataseed.binance.org"


# --------------------------------------------------------------------------
# RPC
# --------------------------------------------------------------------------

def rpc_call(rpc_url: str, method: str, params: list, timeout: float = 20.0):
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()
    request = urllib.request.Request(
        rpc_url, data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "evm-risk-scanner/1.0"},
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(urllib.request.getproxies())
    )
    with opener.open(request, timeout=timeout) as response:
        body = json.loads(response.read().decode())
    if "error" in body:
        raise RuntimeError(f"RPC error on {method}: {body['error']}")
    return body["result"]


def _slot_address(word_hex: str) -> str | None:
    """Extract an address from a 32-byte storage word, None if zero."""
    raw = word_hex[2:] if word_hex.startswith("0x") else word_hex
    raw = raw.rjust(64, "0")
    if int(raw, 16) == 0:
        return None
    return "0x" + raw[-40:]


def find_selectors(bytecode: bytes) -> list[dict]:
    """Find watched selectors referenced as PUSH4 (0x63) in bytecode."""
    found = []
    for signature, (category, note, weight) in WATCHED_FUNCTIONS.items():
        needle = b"\x63" + selector(signature)
        if needle in bytecode:
            found.append({
                "signature": signature,
                "selector": "0x" + selector(signature).hex(),
                "category": category,
                "note": note,
                "weight": weight,
            })
    return found


def scan(address: str, rpc_url: str = DEFAULT_RPC, call=None) -> dict:
    """Scan one address. `call(method, params)` is injectable for tests."""
    if call is None:
        def call(method, params):  # noqa: E731
            return rpc_call(rpc_url, method, params)

    address = address.strip().lower()
    if not (address.startswith("0x") and len(address) == 42):
        raise ValueError(f"not an EVM address: {address!r}")
    int(address[2:], 16)  # raises on non-hex

    code_hex = call("eth_getCode", [address, "latest"]) or "0x"
    bytecode = bytes.fromhex(code_hex[2:]) if code_hex != "0x" else b""

    report: dict = {
        "address": address,
        "rpc": rpc_url,
        "is_contract": len(bytecode) > 0,
        "bytecode_size": len(bytecode),
        "proxy": {"is_proxy": False},
        "functions": [],
        "risk_score": 0,
        "verdict": "",
        "reasons": [],
    }
    if not bytecode:
        report["verdict"] = "BUKAN KONTRAK"
        report["reasons"].append("no bytecode at this address (EOA or wrong chain)")
        return report

    impl = _slot_address(call("eth_getStorageAt", [address, EIP1967_IMPLEMENTATION, "latest"]))
    admin = _slot_address(call("eth_getStorageAt", [address, EIP1967_ADMIN, "latest"]))
    beacon = _slot_address(call("eth_getStorageAt", [address, EIP1967_BEACON, "latest"]))
    if impl or beacon:
        report["proxy"] = {
            "is_proxy": True,
            "implementation": impl,
            "admin": admin,
            "beacon": beacon,
        }
        report["risk_score"] += 3
        report["reasons"].append(
            "EIP-1967 proxy: logic can be swapped by the admin/owner"
        )

    functions = find_selectors(bytecode)
    report["functions"] = functions
    categories = set()
    for fn in functions:
        report["risk_score"] += fn["weight"]
        if fn["weight"] > 0 and fn["category"] not in categories:
            categories.add(fn["category"])
            report["reasons"].append(f"{fn['signature']}: {fn['note']}")

    score = report["risk_score"]
    if score >= 6:
        report["verdict"] = "RISIKO TINGGI"
    elif score >= 3:
        report["verdict"] = "HATI-HATI"
    elif score >= 1:
        report["verdict"] = "RISIKO RENDAH"
    else:
        report["verdict"] = "TIDAK ADA SINYAL KUAT"
        report["reasons"].append(
            "no watched owner functions found in bytecode (not a safety guarantee)"
        )
    return report


def format_report(report: dict) -> str:
    lines = [
        f"Address   : {report['address']}",
        f"Contract  : {'yes' if report['is_contract'] else 'no'}"
        f" ({report['bytecode_size']} bytes bytecode)",
    ]
    proxy = report["proxy"]
    if proxy.get("is_proxy"):
        lines.append("Proxy     : YES (EIP-1967)")
        if proxy.get("implementation"):
            lines.append(f"  implementation: {proxy['implementation']}")
        if proxy.get("admin"):
            lines.append(f"  admin         : {proxy['admin']}")
        if proxy.get("beacon"):
            lines.append(f"  beacon        : {proxy['beacon']}")
    else:
        lines.append("Proxy     : no EIP-1967 slots set")
    if report["functions"]:
        lines.append("Owner-power functions found:")
        for fn in report["functions"]:
            lines.append(f"  {fn['selector']}  {fn['signature']}  - {fn['note']}")
    lines.append(f"Risk score: {report['risk_score']}")
    lines.append(f"Verdict   : {report['verdict']}")
    for reason in report["reasons"]:
        lines.append(f"  - {reason}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan an EVM contract for proxy/owner-power risk signals."
    )
    parser.add_argument("address", help="contract address (0x...)")
    parser.add_argument("--rpc", default=DEFAULT_RPC,
                        help=f"JSON-RPC endpoint (default {DEFAULT_RPC})")
    parser.add_argument("--json", action="store_true", help="output JSON")
    args = parser.parse_args(argv)
    try:
        report = scan(args.address, args.rpc)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2) if args.json else format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

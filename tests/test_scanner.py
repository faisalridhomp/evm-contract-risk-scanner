"""Unit tests with a fake RPC client. Run: python3 -m unittest discover tests"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evm_risk_scanner import (  # noqa: E402
    EIP1967_ADMIN,
    EIP1967_IMPLEMENTATION,
    find_selectors,
    keccak256,
    scan,
    selector,
)

ZERO_WORD = "0x" + "00" * 32


def word_with_address(address: str) -> str:
    return "0x" + "00" * 12 + address[2:]


def fake_call(code_hex: str, storage: dict | None = None):
    storage = storage or {}

    def call(method, params):
        if method == "eth_getCode":
            return code_hex
        if method == "eth_getStorageAt":
            return storage.get(params[1], ZERO_WORD)
        raise AssertionError(f"unexpected method {method}")

    return call


def bytecode_with(*signatures: str) -> str:
    code = b"\x60\x80\x60\x40\x52"  # some prologue noise
    for sig in signatures:
        code += b"\x63" + selector(sig) + b"\x14\x60\x10\x57"
    code += b"\x00"
    return "0x" + code.hex()


class KeccakTest(unittest.TestCase):
    def test_empty_vector(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_known_selectors(self):
        self.assertEqual(selector("transfer(address,uint256)").hex(), "a9059cbb")
        self.assertEqual(selector("owner()").hex(), "8da5cb5b")
        self.assertEqual(selector("renounceOwnership()").hex(), "715018a6")
        self.assertEqual(selector("upgradeTo(address)").hex(), "3659cfe6")


class ScanTest(unittest.TestCase):
    def test_eoa_is_not_a_contract(self):
        report = scan("0x" + "11" * 20, call=fake_call("0x"))
        self.assertFalse(report["is_contract"])
        self.assertEqual(report["verdict"], "BUKAN KONTRAK")

    def test_plain_token_low_risk(self):
        code = bytecode_with("owner()", "renounceOwnership()")
        report = scan("0x" + "22" * 20, call=fake_call(code))
        self.assertTrue(report["is_contract"])
        self.assertFalse(report["proxy"]["is_proxy"])
        self.assertEqual(report["risk_score"], 0)

    def test_mint_blacklist_pause_is_high_risk(self):
        code = bytecode_with(
            "mint(address,uint256)", "blacklist(address)", "pause()",
            "transferOwnership(address)",
        )
        report = scan("0x" + "33" * 20, call=fake_call(code))
        self.assertEqual(report["verdict"], "RISIKO TINGGI")
        cats = {fn["category"] for fn in report["functions"]}
        self.assertTrue({"mint", "blacklist", "pause"} <= cats)

    def test_eip1967_proxy_detected(self):
        impl = "0x" + "ab" * 20
        admin = "0x" + "cd" * 20
        storage = {
            EIP1967_IMPLEMENTATION: word_with_address(impl),
            EIP1967_ADMIN: word_with_address(admin),
        }
        code = bytecode_with("upgradeTo(address)")
        report = scan("0x" + "44" * 20, call=fake_call(code, storage))
        self.assertTrue(report["proxy"]["is_proxy"])
        self.assertEqual(report["proxy"]["implementation"], impl)
        self.assertEqual(report["proxy"]["admin"], admin)
        self.assertEqual(report["verdict"], "RISIKO TINGGI")

    def test_selector_without_push4_is_ignored(self):
        # Selector bytes sitting in constant data, no PUSH4 opcode before them.
        code = "0x" + (b"\x00" + selector("mint(address,uint256)")).hex()
        self.assertEqual(find_selectors(bytes.fromhex(code[2:])), [])

    def test_bad_address_rejected(self):
        with self.assertRaises(ValueError):
            scan("not-an-address", call=fake_call("0x"))


if __name__ == "__main__":
    unittest.main()

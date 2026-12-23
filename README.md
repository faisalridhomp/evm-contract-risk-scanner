# evm-contract-risk-scanner

First-pass risk triage for any EVM contract, straight from a public
JSON-RPC endpoint. No API key, no wallet, no dependencies (Python 3.10+
stdlib only).

Before buying a token or approving a contract, this answers in seconds:

- Is there actually a contract at this address?
- Is it an **EIP-1967 proxy** (logic can be swapped by an admin)?
- Which **owner powers** exist in the bytecode: `mint`, `pause`,
  `blacklist`, fee setters, `withdraw`, `upgradeTo`,
  `transferOwnership`, trading switches, max-tx limits?

## Usage

```bash
python3 evm_risk_scanner.py 0x55d398326f99059fF775485246999027B3197955
```

Default RPC is BNB Chain (`https://bsc-dataseed.binance.org`). Point it at
any EVM chain:

```bash
python3 evm_risk_scanner.py <address> --rpc https://eth.llamarpc.com
python3 evm_risk_scanner.py <address> --json
```

## Example output (USDT on BNB Chain, live)

```text
Address   : 0x55d398326f99059ff775485246999027b3197955
Contract  : yes (4413 bytes bytecode)
Proxy     : no EIP-1967 slots set
Owner-power functions found:
  0xa0712d68  mint(uint256)  - owner can create new supply
  0xf2fde38b  transferOwnership(address)  - ownership is transferable, not renounced
  0x715018a6  renounceOwnership()  - ownership can be renounced
  0x8da5cb5b  owner()  - contract has an owner
Risk score: 4
Verdict   : HATI-HATI
```

Verdicts: `BUKAN KONTRAK` (no bytecode), `TIDAK ADA SINYAL KUAT`,
`RISIKO RENDAH`, `HATI-HATI`, `RISIKO TINGGI`.

## How it works

1. `eth_getCode` for the deployed bytecode.
2. `eth_getStorageAt` on the three EIP-1967 slots (implementation, admin,
   beacon).
3. Selector scan: function selectors are computed with a bundled pure
   Python Keccak-256 and matched against `PUSH4` opcodes in the bytecode,
   so selector bytes sitting in constant data do not false-positive.

## Honest limitations

- This is triage, not an audit. A clean result is **not** a safety
  guarantee.
- Owner powers under non-standard signatures, behind a
  fallback/`delegatecall`, or in a proxy implementation contract will not
  show up. Scan the implementation address too when a proxy is detected.
- Finding a function does not prove who can call it or under what guard;
  that needs source/ABI review.
- Trusted issuers (e.g. a stablecoin) legitimately keep mint powers.
  Context decides whether a signal is a red flag.

## Tests

```bash
python3 -m unittest discover tests
```

8 unit tests with a fake RPC client, including Keccak-256 vectors and
proxy/mint/blacklist fixtures.

## License

MIT

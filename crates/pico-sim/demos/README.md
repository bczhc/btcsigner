# `pico-sim` Demo TX JSONs & Configs

Standalone unsigned `TxJson` fixtures that can be imported directly into the Web app, signed by the Host CLI, or loaded into `pico-sim`.

## Test Keys (mainnet, passphrase `""`)

- **Key A** (`demo-config.json` / `--demo`):
  - Mnemonic: `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`
  - BIP84 WIF: `KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d`
  - PubKey: `0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c`
- **Key B** (`cosigner-b-config.json`):
  - Mnemonic: `zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong`
  - BIP84 WIF: `L1ypUvV7SHhvuC4FgueiGLhCf8JSpUhtQ5ojN824KdA88pGcykm9`
  - PubKey: `030756317ceec8a038de22a93abac5ea45b6cf496a9a32fb19008c460f468da4ed`

- A BIP86 WIF: `KyRv5iFPHG7iB5E4CqvMzH3WFJVhbfYK4VY7XAedd9Ys69mEsPLQ`
- A BIP44 WIF: `L4p2b9VAf8k5aUahF1JCJUzZkgNEAqLfq8DDdQiyAprQAKSbu8hf`

The first two WIFs and compressed public keys use BIP84. All paths use account 0, receive branch 0, index 0. These are public test vectors. Never fund them.

## Demo Transactions

| # | File | Description |
|---|---|---|
| 1 | `01_basic.json` | 1 P2WPKH input (Key A) → P2TR ext + P2WPKH self + P2A + long `OP_RETURN` |
| 2 | `02_multisig_2sig.json` | 1 P2WSH input with 2 `@sig:` slots both signed by Key A |
| 3 | `03_multisig_partial.json` | 1 P2WSH 2-of-3 multisig input (`@sig:pubA` + `@sig:pubB`) for parallel `BTCP1` cosigning |
| 4 | `04_multi_in.json` | 3 standard inputs (P2WPKH + P2TR + P2PKH, all Key A) → 2 outputs |
| 5 | `05_mixed_partial.json` | 3 inputs mixing Key A P2TR + Key B P2WPKH + shared 2-of-3 P2WSH (Key A + Key B) |
| 6 | `06_warnings.json` | `SIGHASH_ALL\|ANYONECANPAY` + high P2A (500k sat) + burning `OP_RETURN` + high fee (15.2%) |

## Usage

```bash
# Default demo (Key A unlocked + all 6 TXs; press T to cycle or 1..6 to jump)
cargo run -p pico-sim -- --demo

# Parallel cosigner B (Key B unlocked + partial multisig TXs)
cargo run -p pico-sim -- --config crates/pico-sim/demos/cosigner-b-config.json

# Load any custom TX JSONs or directory
cargo run -p pico-sim -- --demo --tx path/to/custom.json
cargo run -p pico-sim -- --ephemeral --tx-dir crates/pico-sim/demos
```

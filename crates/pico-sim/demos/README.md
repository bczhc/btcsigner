# `pico-sim` Demo TX JSONs & Configs

Standalone unsigned `TxJson` fixtures that can be imported directly into the Web app, signed by the Host CLI, or loaded into `pico-sim`.

## Test Keys (mainnet, passphrase `""`)

- **Key A** (`demo-config.json` / `--demo`):
  - Mnemonic: `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`
  - WIF: `KzPmh6XnD57tLQ7pwjPA3VcqiJd5GxEvLqJiEGLUyeuFnL1HH9LG`
  - PubKey: `029058af2e7b6f0dc54d96925b80868515bf87f3158e95afce81927b3b772d5b24`
- **Key B** (`cosigner-b-config.json`):
  - Mnemonic: `zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong`
  - WIF: `L3Lm9d1U6oew4LPByrDHSyZMUC5JHXgZcd8kYnahmCeQ2mhLoazh`
  - PubKey: `033776e8d6dcbd04490544ad4779d5273401ddc1075aa615a39a6e32fec4cc0af8`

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

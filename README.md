# btcsigner

极简的 Bitcoin 交易构造与离线签名工具集，支持 **P2WPKH** 和 **P2PKH** 两种标准输入（非标/刻链输入支持手动透传）。

整个生态围绕统一的**未签名交易 JSON 标准**与共享 `no_std` 核心库（`crates/btcsigner-core`）组织，覆盖四端：
- **Web 热端**（`web/` + `crates/btcsigner-wasm`）：纯静态网页，构造交易、冷签导出、网页热签、解码核对与广播（取代旧版 `bitcoin-tx-builder`）。
- **离线 CLI**（`src/`）：命令行冷端签名器与密钥/助记词工具。
- **Pico 硬件冷钱包**（[`pico/`](./pico/README.md)）：RP2040 无网冷钱包固件（详见 [`pico/README.md`](./pico/README.md) 与用户说明书 [`pico/MANUAL.md`](./pico/MANUAL.md)）。
- **Android 辅助 App**（`pico-android-helper/`）：红外发送未签名 JSON + 扫 QR 收回签名 Hex。

---

## 仓库结构

```text
btcsigner/
├── Cargo.toml                 # Cargo workspace + Host CLI 包 (btcsigner)
├── crates/
│   ├── btcsigner-core/        # #![no_std] + alloc 共享核心（TxJson、脚本/地址、P2WPKH/P2PKH 签名、vsize/dust、解码）
│   └── btcsigner-wasm/        # WASM 绑定层（wasm-bindgen --target web + QR SVG）
├── web/                       # 热端 Web 应用（Vue 3 + TS + Vite，纯静态部署，支持电脑/手机）
├── src/                       # Host CLI（btcsigner / utxo2json / wif2addr / bip39 / keygen / hdaddr / seed2addr）
├── tests/                     # 端到端回归测试
├── pico/                      # RP2040 硬件冷钱包（独立 build，复用 crates/btcsigner-core）
└── pico-android-helper/       # Android 红外/QR 辅助 App
```

---

## Web 热端（`web/`）

基于 Vue 3 + TypeScript + Vite + Rust WASM 的纯静态应用（白色主题，自适应桌面与手机），核心编解码与签名逻辑直接来自 `btcsigner-core`，保证网页热签与 CLI / Pico 逐字节一致。

### 主要能力
- **全局网络与端点**：`mainnet` / `testnet4` 切换，可自定义 mempool / Esplora API Base URL（自动通过创世块哈希校验端点网络一致性，杜绝混网）。
- **导入**：支持导入未签名 JSON（替换或追加）、原始交易 Hex，或直接输入 `txid` 从链上拉取（可选同时拉取 `prevout` 以便重签 / RBF）。
- **Inputs**：按地址查 UTXO 勾选追加、弹窗批量追加 `txid:vout`、手动输入；每条输入支持**待签名**与**已满足/透传**双模式（透传导出严格省略 `prevScriptPubKey`），支持 RBF 开关与 `sequence` / `version` / `lockTime` 高级选项。
- **Outputs**：收款地址（支持 P2WPKH / P2PKH / P2SH / P2WSH / P2TR / **P2A `bc1pfeessrawgf`**，严格校验网络）、`OP_RETURN`（UTF-8 / Hex）与原始 `scriptPubKey`；所有金额框支持简单四则运算（如输入 `1290084-1000` 后按 Tab/Enter 自动求值）。
- **交易概览与防呆**：独立展示输入（红字地址）/输出（绿字地址）、总输入/总输出/矿工费、完整体积明细（`vB / B / Base / Witness / WU`）、手动费率试算与一键调费/自动找零、Dust 警告（含 P2A 240 sat / P2PK 按标准公式）与超额阻断；各处脚本/Witness 均提供 `i` 图标弹窗查看 ASM / 类型 / 地址 / UTF-8 预览。
- **冷签导出（默认）**：输出紧凑/格式化标准 JSON、字节数、SHA-256、Pico IR 预计包数与二维码。
- **网页热签**：多行明文 WIF（仅存于内存，绝不写 storage/URL）、跨网拦截、实时四态 Dry-run 输入匹配（可签名 / 缺失 Key / 透传 / 不支持）、**逐输入独立选择 Sighash**。
- **回填核对与广播**：独立面板，回填冷签或热签产出的 Hex，本地 WASM 解码核对 TXID、实际体积、输出及矿工费后一键广播（`POST /tx`）。

### 构建与运行

```sh
cd web
pnpm install
pnpm run build:all   # 先编译 btcsigner-wasm，再打包纯静态站点到 web/dist/
pnpm run dev         # 启动开发服务器（已开启 LAN 访问，手机可同网访问）
```

---

## 统一未签名交易 JSON 标准

Web、CLI、Pico、Android Helper 均使用同一 JSON 结构：

```jsonc
{
  "version": 2,
  "lockTime": 0,
  "in": [
    {
      "outpointTxId": "<64位hex，显示序>",
      "outpointIndex": 0,
      "sequence": 4294967293,
      "scriptSig": "",
      "witness": [],
      "prevScriptPubKey": "0014…",   // 有该字段 => 待签名
      "prevAmount": 50000            // prevout 金额(sat)。P2WPKH 必需；也用于 fee 显示
    },
    {
      "outpointTxId": "…",
      "outpointIndex": 1,
      "sequence": 4294967293,
      "scriptSig": "",
      "witness": ["<数据>", "<witnessScript>"]   // 省略 prevScriptPubKey => 已满足/透传，原样保留
    }
  ],
  "out": [
    { "amount": 49000, "scriptPubKey": "0014…" },
    { "amount": 0,     "scriptPubKey": "6a026869" }
  ]
}
```

判定规则：
- 输入带 `prevScriptPubKey` → 需要签名，自动匹配 `P2WPKH` 或 `P2PKH`；匹配不上会告警并跳过。
- 输入不带 `prevScriptPubKey` → 视为**已满足/透传**，`scriptSig` 与 `witness` 原样保留（刻链或非标脚本用法）。

---

## 离线 CLI（Host）

### 构建与测试

```sh
cargo build --release
cargo test
```

### `btcsigner`（离线签名）

```sh
btcsigner <tx.json> --key <WIF> [--key <WIF> ...] [--network <mainnet|testnet4>] [--sighash <int>] [--yes] [--out <file>]
```

- `--key <WIF>` / `--key-file <path>`：可重复传入多把私钥，每个输入自动匹配第一把能签的 key。
- `--network <mainnet|testnet4>`：默认 `mainnet`，严格校验 WIF 主网/测试网一致性。
- `--sighash <int>`：默认 `1`（`SIGHASH_ALL`）。
- 签名前打印人工确认摘要，确认后输出签名 Hex 与 TXID（勿随意用 `--yes` 绕过）。

| 支持的输入类型 | 说明 |
|---|---|
| P2WPKH | SegWit，BIP143 sighash 承诺金额，签名器可核对 amount |
| P2PKH | Legacy，sighash 不承诺金额，金额依赖传入的 `prevAmount` |

其余（P2SH / P2WSH / P2TR / P2PK / P2A / 自定义脚本）不自动签名，按透传或未匹配跳过处理。

### 辅助工具

- **`utxo2json`**：从 `txid:vout` 文本清单拉取 prevout 并生成输入 JSON（热端辅助；Web 端批量追加已可替代）：
  ```sh
  utxo2json utxos.txt --network testnet4 [--base-url <url>] [--out unsigned.json]
  ```
- **`wif2addr`**：离线将 WIF 派生为 secret / 公钥 / P2WPKH·P2PKH 地址与 scriptPubKey：
  ```sh
  wif2addr [--network testnet4] <WIF>
  ```
- **`bip39`**：BIP39 助记词生成、校验与 seed 派生：
  ```sh
  bip39 new  [--words 12|15|18|21|24] [--entropy <hex>]
  bip39 seed <助记词> [--passphrase <p>]
  bip39 check <助记词>
  ```
- **`keygen` / `hdaddr`**：
  ```sh
  keygen                                      # OS RNG + stdin 随机输入 -> 12 词 + 地址/QR（空 passphrase）
  hdaddr <助记词> [--salt <s>] [--network <mainnet|testnet4>]   # 标准 BIP84 m/84'/coin'/0'/0/0（与 Pico 规则不同）
  ```
  > 若给 `keygen` 生成的助记词设置非空 passphrase，请用 `seed2addr --passphrase <p>` 并与 Pico 解锁地址核对后再收款。

### `seed2addr` 与 Pico 密钥派生规范

```sh
seed2addr <助记词> [--passphrase <p>] [--network <mainnet|testnet4>]
```

Pico 冷钱包与 `seed2addr` 共用同一套极简（非 HD）派生约定：
1. **校验**：12 词均在 BIP39 英文词表内，且通过 4-bit BIP39 checksum。
2. **BIP39 Seed（标准）**：`seed = PBKDF2-HMAC-SHA512(password = mnemonic, salt = "mnemonic" + passphrase, 2048 轮, 64 字节)`。
3. **ECC 私钥（非标准）**：直接取 `seed[0..32]` 作为 secp256k1 私钥，不经 BIP32 路径。
4. **地址（标准）**：33 字节压缩公钥 → P2WPKH / P2PKH。

> **独立灾难恢复（任意 Python 3）**：
> ```sh
> python3 -c 'import hashlib; print(hashlib.pbkdf2_hmac("sha512", b"<12 words>", b"mnemonic<passphrase>", 2048)[:32].hex())'
> ```

---

## 安全说明

- 离线仅保护私钥不被窃取，真正防盗币依赖**签名前的摘要核对 + 人工确认**。
- `SIGHASH_ALL` 保证「签名内容 = 广播内容」，但不保证「签名内容 = 你想签的内容」——仍须逐条核对输出地址与金额。
- Legacy（P2PKH）输入签名前无法由 sighash 自核金额，优先使用 SegWit（P2WPKH）。

---

## Pico 硬件冷钱包与 Android 辅助 App

- 硬件冷钱包架构、按键、刷机与 IR/QR 线协议：见 [`pico/README.md`](./pico/README.md)
- 硬件冷钱包非开发者使用说明书：见 [`pico/MANUAL.md`](./pico/MANUAL.md)

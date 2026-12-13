# btcsigner

一个最小化的离线 Bitcoin 签名器（冷钱包核心），目前支持 **P2WPKH** 和 **P2PKH** 两种标准输入。

设计目标：在联网机器上构造好一笔**未签名**交易，把 JSON 送到这台（可以永远不联网的）机器上，
载入 WIF 私钥签名，再把签好的交易 hex 发回联网机器广播。

## 构建

```sh
cargo build --release
```

## 用法

```sh
btcsigner <tx.json> --key <WIF> [--key <WIF> ...] [--network <mainnet|testnet4>] [--sighash <int>] [--yes] [--out <file>]
```

- `<tx.json>`：未签名交易的 JSON 路径，`-` 表示从 stdin 读。
- `--key <WIF>`：私钥（WIF 格式），**可重复**传入多个；签名时每个输入自动匹配列表里第一把能签的 key。
- `--key-file <path>`：从文件读私钥，**每行一个 WIF**，可重复传入（避免进 shell 历史）。
- `--network <mainnet|testnet4>`：网络，默认 `mainnet`。会校验每个 WIF 的主网/测试网类型是否一致。
- `--sighash <int>`：sighash 类型（consensus 值），默认 `1` = `SIGHASH_ALL`。
- `--yes`：跳过交互式确认（打印摘要后直接签）。
- `--out <file>`：把最终交易 hex 写到文件，默认打印到 stdout。

签名前会先打印一份**人工确认摘要**（网络、控制地址、每个输入/输出的地址与金额、fee），
确认后才落笔——这是冷钱包和「盲签名器」的区别，别用 `--yes` 绕过它。

## 输入 JSON

和 `bitcoin-tx-builder` 的交易 JSON 同构，只是每个输入多了两个**可选**字段：

```jsonc
{
  "version": 2,
  "lockTime": 0,
  "in": [
    {
      "outpointTxId": "<64位hex，显示序>",
      "outpointIndex": 0,
      "sequence": 4294967295,
      "scriptSig": "",
      "witness": [],
      "prevScriptPubKey": "0014…",   // 有该字段 => 用密钥签这个输入
      "prevAmount": 50000            // prevout 金额(sat)。P2WPKH 必需；也用于 fee 显示
    },
    {
      "outpointTxId": "…",
      "outpointIndex": 1,
      "sequence": 4294967295,
      "scriptSig": "",
      "witness": ["<数据>", "<witnessScript>"]   // 已满足的输入：原样保留
    }
  ],
  "out": [
    { "amount": 49000, "scriptPubKey": "0014…" },
    { "amount": 0,     "scriptPubKey": "6a026869" }
  ]
}
```

判定规则：

- 输入带 `prevScriptPubKey` → 该输入需要签名。签名器自动匹配它是 `P2WPKH` 还是 `P2PKH`，
  匹配不上会告警并跳过（不打乱其余输入）。
- 输入不带 `prevScriptPubKey` → 视为**已满足**，`scriptSig`/`witness` 原样保留。
  这正是刻链（OP_RETURN / 非标 P2WSH 数据）输入的用法：在热端填好 witness，这里只透传。

## 支持的输入类型

| 类型 | 说明 |
|------|------|
| P2WPKH | segwit，BIP143 sighash 承诺金额，签名器可核对 amount |
| P2PKH  | legacy，sighash **不**承诺金额，金额只能信喂进来的 `prevAmount` |

其余（P2SH、P2WSH、P2TR、多签、自定义脚本）**不处理**，当作已满足输入透传或告警跳过。

## 安全说明

- 离线只保护**私钥不被偷**，不保护「不签一笔坏交易」。请把热端发来的 JSON 当**不可信数据**：
  真正挡住盗币的是**签名前的那份摘要 + 你的人工确认**（以及后续 Pico 上的小屏）。
- `SIGHASH_ALL` 保证「签的东西 = 广播的东西」；冷→热方向被篡改只会得到一笔无效交易（可发现，
  丢不了币）。但它**不**保证「签的东西 = 你想签的东西」——那要靠上面的确认。
- legacy(P2PKH) 输入签名前无法自核金额，尽量用 segwit。

## utxo2json（热端辅助）

从一份 UTXO 清单（`txid:vout` 每行一条）自动拉取每个 prevout 的 scriptPubKey 和金额，
生成「输入已填好」的交易 JSON，直接喂给 tx-builder（省得逐个手填）。

```sh
utxo2json utxos.txt --network testnet4 [--out unsigned.json]
```

- 走 mempool.space 的 API（`--base-url` 可换成自建节点）。
- `--network mainnet|testnet4`，默认 mainnet。
- 输出里 `out` 留空，输出到 tx-builder 里再加。
- 这是**热端**工具（要联网），与冷端 `btcsigner` 分开用。

## wif2addr（WIF → 地址）

纯派生（不签名、不联网），从 WIF 打印 secret / 公钥 / P2WPKH·P2PKH 地址与 scriptPubKey，
用来和另一套独立实现交叉验证 WIF↔地址 的对应关系。

```sh
wif2addr <WIF>                      # 或 --key <WIF>、--key-file <path>
wif2addr --network testnet4 <WIF>
```

## bip39（助记词）

BIP39 助记词的生成、校验、seed 派生（直接实现规范，内置英文词表）。

```sh
bip39 new  [--words 12|15|18|21|24] [--entropy <hex>]   # 生成助记词
bip39 seed <助记词> [--passphrase <p>]                    # 派生 64 字节 seed
bip39 check <助记词>                                       # 校验 + 打印 entropy
```

- 生成新私钥请用 `--entropy` 提供**自己掷骰子/硬币**得到的熵，别默认用 OS RNG。
- `seed` 用了 BIP39 的 PBKDF2-HMAC-SHA512（2048 轮，NFKD 规范化，可选 passphrase）。
- 已用官方测试向量验证（`abandon … about` + `TREZOR` → `c55257c3…`）。

## keygen / hdaddr（私钥生成 + 派生地址）

```sh
keygen                                      # OS RNG + stdin 一行随机输入 -> 12 词助记词 + 地址/QR
hdaddr <助记词> [--salt <s>] [--network <mainnet|testnet4>]
```

- `keygen`：把 OS RNG 的 128 位熵和你的输入（SHA256 后逐字节 XOR）混合，打印 12 个助记词，并按 `seed2addr` 规则（**空 passphrase**）打印主网 P2WPKH / P2PKH 地址及二维码。
  > **注意**：如果你准备给这组助记词加非空 passphrase，**不要**往 `keygen` 打印的地址打币；请用下面的 `seed2addr --passphrase <p>` 并与 Pico 解锁后显示的地址核对一致再收款。
- `hdaddr`：BIP39 seed → BIP32 master → **BIP84 m/84'/coin'/0'/0/0** → P2WPKH 地址 + WIF（标准 HD 钱包/交易所通用，**与 Pico 冷钱包的派生规则不同**）。

## seed2addr 与密钥派生规范（助记词 + passphrase → 私钥）

```sh
seed2addr <助记词> [--passphrase <p>] [--network <mainnet|testnet4>]
```

**Pico 冷钱包**与 `seed2addr` 共用同一套极简（非 HD）派生约定：

1. **校验**：12 词必须全部在 BIP39 英文词表内，且满足 4-bit BIP39 checksum（128 bit 熵 + 4 bit SHA-256 校验和）。
2. **BIP39 Seed（标准）**：`seed = PBKDF2-HMAC-SHA512(password = mnemonic, salt = "mnemonic" + passphrase, 2048 轮, 64 字节)`（英文助记词单空格拼接，passphrase 可为空；`"mnemonic"` 前缀由 BIP39 规范规定）。
3. **ECC 私钥（非标准）**：直接取 `seed[0..32]`（前 256 位大端标量）作为 secp256k1 私钥，不经 BIP32 派生路径。
4. **地址（标准）**：33 字节压缩公钥 → P2WPKH（`bc1q...` / `tb1q...`）与 P2PKH（`1...` / `m/n...`）。

> **灾难恢复（独立于本仓库）**：此映射与市面 HD 钱包不兼容，若日后脱离本仓库恢复资产，用任意 Python 3 即可算出 32 字节原始私钥（转 WIF 后可导入任意钱包）：
> ```sh
> python3 -c 'import hashlib; print(hashlib.pbkdf2_hmac("sha512", b"<12 words>", b"mnemonic<passphrase>", 2048)[:32].hex())'
> ```

## 结构

- `src/lib.rs` + `bip32` / `bip39` / `model` / `key` / `sign` / `summary`：可复用核心库。
- `src/main.rs`：冷端 CLI，只做参数解析、IO 和渲染。
- `src/bin/utxo2json.rs`：热端辅助，UTXO 清单 → 输入 JSON。
- `src/bin/wif2addr.rs`：WIF → 地址 / scriptPubKey，交叉验证用。
- `src/bin/bip39.rs`：BIP39 助记词生成/校验/seed。
- `src/bin/keygen.rs`：私钥生成（OS RNG + 用户输入 → 12 词）。
- `src/bin/hdaddr.rs`：助记词 + salt → BIP84 P2WPKH 地址 + WIF。
- `src/bin/seed2addr.rs`：助记词 + salt → 前 256 位当私钥 → WIF + P2WPKH/P2PKH（非标准）。
- `src/english.txt`：BIP39 英文词表（2048 词）。
- `tests/roundtrip.rs`：JSON → 签名 → 序列化 → 反序列化 → 验签 的端到端回归测试。

## Pico 冷钱包（`pico/`）

Raspberry Pi Pico（RP2040）上的无网冷端：`no_std` Rust + embassy-rp，128×64 SSD1306 OLED，
红外接收 + USB CDC（调试）+ 直键莫尔斯电键。

- **收**：GP5 收未签名交易（红外帧协议见下）；签名前依次核对 SHA-256、输入/输出与匹配统计、金额与手续费（溢出或输出大于输入直接拒绝）。
- **管 key**：GP9 直键按莫尔斯敲 12 词 BIP39 助记词加 key（录入完成校验 4-bit BIP39 checksum，敲错可按 BACK 保留已输单词回改），仅将助记词词表索引持久化到 flash 最后一扇区（最多 8 把）；每次开机均为锁定状态，在 Key Manager 中选中某把 key 后按 OK 输入 BIP39 passphrase（可为空，最长 128 字符）方在 RAM 派生出私钥，掉电自动清零；删除需在详情页按 NEXT 后再连按 3 次 NEXT 确认。
- **签**：只签 P2WPKH / P2PKH，按每个输入的 `prevScriptPubKey` 自动匹配 RAM 中已解锁的 key；匹配不上报「key not found」而不瞎签。
- **出**：签名结果以 **QR 分片**轮播输出（手机扫），同时 USB CDC + defmt RTT 各打一份（调试用）。

按键（均低电平有效）：GP1=back（Idle 界面长按 0.8s 切换 `mainnet` / `testnet4`），GP2=OK（Idle 界面长按 0.8s 清零内存并软重启，用于锁定所有已解锁 key），GP3=next，GP4=进 bootsel，GP9=莫尔斯键（`----` 退格、`........` 清空当前词/passphrase）。
引脚见 `pico/PINMAP.md`，flash 布局见 `pico/FLASH.md`。

```sh
cd pico
cargo build --release --bin signer
./flash-pico target/thumbv6m-none-eabi/release/signer
```

## Android 热端（`pico-android-helper/`）

手机端 companion：**发**未签名交易（红外）+ **收**签名交易（扫 QR）。

- 包名 `pers.zhc.android.picohelper`，应用名「Pico Signer Helper」。
- 「发送未签名交易 (IR)」：把交易 JSON 文本按 31 字节分包、NEC 红外帧发出去。
- 「扫描签名 (QR)」：ZXing 连续扫 `BTC1…` 分片 → 按片号重组 → SHA256 校验 → 显示完整签名 hex + 复制。

```sh
cd pico-android-helper
./gradlew assembleDebug   # APK: app/build/outputs/apk/debug/app-debug.apk
```

## 线协议（热 ↔ 冷）

### 红外（手机 → Pico，未签名交易）

NEC 38 kHz，9ms/4.5ms 引导，560/1690 µs 数据位。消息按 31 字节分包，每帧：

```
[seq(1)] [data(≤31)] [sha256(seq+data) 前 4 字节]
```

`seq=0` 是头帧，`data` 只含 1 字节 = 总批数。帧间留 100ms 让接收端识别边界。

### QR（Pico → 手机，签名交易）

每个 QR 是纯 ASCII：

```
BTC1<i>/<n>/<sha16>/<HEX>
```

- `BTC1`：magic + 协议版本。
- `<i>/<n>`：片号（1 起）/ 总片数。
- `<sha16>`：`SHA256(完整签名 tx)` 前 8 字节的大写 hex（每片相同）。
- `<HEX>`：本片数据大写 hex（每片 100 字节 = 200 hex 字符）。

手机按片号拼回 hex → 解码 → 算 SHA256 前 8 字节 → 比对 `<sha16>`，一致才用。

## 仓库结构与 Web 热端（`web/`）

核心交易 JSON 模型、地址/脚本编解码与 P2WPKH/P2PKH 签名逻辑统一收敛在 `no_std` crate `crates/btcsigner-core`，由 Host CLI、Pico 固件（`pico/`）和 Web WASM（`crates/btcsigner-wasm`）三端共同复用。

`web/` 是基于 Vue 3 + TypeScript + Vite + WASM 的纯静态热端应用（支持电脑与手机自适应、白色主题），替代旧的 `bitcoin-tx-builder`：

- 全局 `mainnet` / `testnet4` 切换与自定义 mempool/Esplora API URL（含创世块网络一致性检测）。
- 按地址查 UTXO、批量粘贴 `txid:vout` 自动拉取 prevout、待签名/透传双模式输入（透传导出严格省略 `prevScriptPubKey`）、RBF 开关与 `version`/`lockTime` 高级选项。
- 收款地址（含 P2A `bc1pfeessrawgf`） / `OP_RETURN`（UTF-8/Hex）/ 原始脚本输出、实时 `vsize` 与手动费率试算、自动找零与防呆（输出超输入、dust、高手续费）。
- **冷签导出（默认）**：紧凑/格式化 JSON、SHA-256 与 Pico IR 分包数、QR 码，以及回填已签名 Hex 本地解码核对与一键广播。
- **网页热签**：多 WIF 仅存内存、跨网拦截、实时四态 Dry-run 输入匹配（可签/缺 Key/透传/不支持）、一键签名与广播。

```sh
cd web
pnpm install
pnpm run build:all   # 先编译 btcsigner-wasm，再打包静态站点到 web/dist/
pnpm run dev         # 本地开发预览
```

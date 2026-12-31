# btcsigner 架构

## 交易如何流转

1. Web 生成 `TxJson`，可从用户指定的 Esplora 端点取得 UTXO 或前序输出。冷签导出使用紧凑 JSON，界面显示其字节数、SHA-256 和预计红外分包数。
2. Android Helper 将原始 JSON 字节编码为红外帧。Pico 组装帧、检查传输完整性并提示缺失批次。用户在 OLED 核对摘要与各输出，再确认签名。也可用 CLI 离线签名或在网页内用 WIF 热签。
3. Pico 通过分片二维码返回完整交易（`BTC1`）或签名补丁（`BTCP1`）。Android 扫描重组后，向 Web 回填交易 Hex 或 `BTCP1:<hex>`。多位签名者可以各自签同一份草稿，按不同顺序回填补丁。
4. Web 在本地解码并与草稿核对。用户可复制、下载，或在允许联网时选择向配置的端点广播。签名端无需连接区块链。

## 代码边界

| 位置 | 职责 |
|---|---|
| [btcsigner-core](crates/btcsigner-core/src/) | `no_std + alloc`。交易模型、脚本、地址、体积及费用估计、签名、补丁编解码和验签 |
| [btcsigner-wasm](crates/btcsigner-wasm/src/) 和 [web](web/) | wasm-bindgen 接口、脚本编辑器、Vue 页面、网络请求及广播 |
| [CLI](src/) | 本机签名、摘要、密钥及地址工具 |
| [btcsigner-pico-app](crates/btcsigner-pico-app/src/) | 共享状态机、按键、莫尔斯、红外解码、助记词、签名确认、OLED 绘制、QR 分片和分网络的双扇区存储逻辑 |
| [pico](pico/) | 独立 Cargo 工程。Embassy 驱动 RP2040 的 GPIO、ADC、ROSC、I²C 和 Flash，见[设备手册](pico/MANUAL.md)及[存储格式](pico/FLASH.md) |
| [pico-sim](crates/pico-sim/) | SDL2 和无头脚本驱动同一应用，替代硬件输入、时钟和显示。模拟器与固件共用存储逻辑，24 KiB 映像中主网和 Testnet4 各占两个扇区，各可存 8 组助记词，另有两个独立扇区保存设备设置 |
| [pico-android-helper](pico-android-helper/) | Android 红外发送、补发、扫码与分片重组。独立实现传输协议 |

根工作区包含 CLI、核心库、WASM、共享应用和模拟器。测试与构建命令见 [README](README.md#桌面模拟器与构建验证)。

## 交易模型与签名

[模型定义](crates/btcsigner-core/src/model.rs)与[可运行样例](crates/pico-sim/demos/)是字段及编码的依据。金额单位为 sat，脚本使用十六进制。输入按以下规则处理。

| 输入 | 处理 |
|---|---|
| 有 `prevScriptPubKey` 且解锁数据为空 | 自动匹配 P2WPKH、P2PKH 或 P2TR key path |
| `witness` 或 `scriptSigItems` 含 `@sig:<pubkey>[:<sighash>][:cs=<offset>]` | 按 P2WSH、P2SH、P2SH-P2WSH 或 P2SH-P2WPKH 模板核对脚本并填槽 |
| 缺少前序脚本且没有占位符，或已有完整显式解锁数据 | 透传，保留原有 scriptSig 和 witness。空解锁的 P2A 可省略前序脚本 |

`scriptSigItems` 是使用最小推栈编码的列表，与非空 `scriptSig` 互斥。ECDSA 默认使用 ALL，Taproot 默认使用 DEFAULT。模板槽可指定独立的 ECDSA sighash。SegWit 签名需要 `prevAmount`。非 ANYONECANPAY 的 Taproot 签名还需要所有输入的前序金额和脚本。Legacy 签名不承诺输入金额。离线显示的费用依赖所提供的前序数据，签名器未独立查询 UTXO。

主网和 Testnet4 的 P2A 脚本均为 `51024e73`，地址分别为 `bc1pfeessrawgf` 和 `tb1pfees9rn5nz`。Web 仅在单载荷编辑器能逐字节重建原脚本时转换 OP_RETURN，其余保留原始脚本。两类输出均排除在自动找零之外。

## 合并与核对的保证

- [BTCP1](crates/btcsigner-core/src/patch.rs) 的 `tx_fp8` 是交易骨架哈希的前 8 字节，用于匹配草稿。它覆盖版本、锁定时间、输入引用、序列号、前序脚本和金额、输出金额和脚本。它不包含解锁数据、占位符或 sighash 策略，不能认证签名者。
- 合并前用本地草稿计算签名摘要，核对新填入的 ECDSA 或 Schnorr 签名、公钥、槽位和 sighash。相同数据重复提交不计为新增。冲突或验证失败时整份补丁不生效。
- [回填核对](crates/btcsigner-core/src/verify.rs)检查版本、锁定时间、输入输出数量和顺序、各输入的 outpoint 与 sequence、输出金额和原始脚本，以及待签项和模板的固定数据。网页保留本次合并前的草稿复核最终结果，核对失败或编辑中的草稿无效时禁用广播。空编辑器仍允许独立解码和广播，界面会提示缺少草稿。
- 网页按网络和交易骨架跟踪同一轮签名。继续合并补丁时保留第一份草稿。切网、编辑交易骨架、草稿变为无效或追加交易时，清空回填框，并按输入 ID 将本轮填入签名的输入恢复到合并前的解锁模板。已删除的输入不会恢复。替换草稿或新建交易会结束本轮签名。
- [Web 草稿](web/src/utils/drafts.ts)按网络自动保存在 `localStorage`。快照保存编辑器和本轮签名前的原始交易，排除 WIF 与广播框。恢复时提取新增签名并调用 `apply_sig_patch` 重新核验，核对合并结果后重建输入 ID 到原模板的映射。缓存内容不具备来源认证，仍需在设备上核对交易。
- 从外部导入的半签名草稿中已填好的字节按固定数据处理。没有原始槽信息就无法追溯这些签名的策略。上述检查不执行任意 Bitcoin Script，不验证链上可花费性或节点接收策略。槽位填满只代表组装完成。

## 命令行和密钥恢复

```sh
btcsigner <tx.json> --key-file <file> [--network mainnet|testnet4] [--sighash <value>] [--partial] [--out <file>]
utxo2json utxos.txt --network testnet4 [--base-url <url>] [--out unsigned.json]
wif2addr [--network testnet4] <WIF>
bip39 new [--words 12|15|18|21|24] [--entropy <hex>]
bip39 check <words>
bip39 seed <words> [--passphrase <p>]
keygen
hdaddr <words> [--passphrase <p>] [--network mainnet|testnet4] [--account <a>] [--change 0|1] [--index <i>]
```

签名器支持多次传入 `--key` 或 `--key-file`。`--partial` 输出保留未填槽的 JSON。

Pico 采用 12 个英文 BIP39 单词，口令按输入的 ASCII 原文使用，大小写和每一个空格都参与派生。PBKDF2-HMAC-SHA512 以 `mnemonic` 加口令为盐，运行 2048 轮。完整的 64 字节 seed 用于 BIP32。每个槽位只选择一组账户、分支和索引，三者默认都是 0。

| 类型 | 主网默认路径 | Testnet4 默认路径 |
|---|---|---|
| P2WPKH | `m/84'/0'/0'/0/0` | `m/84'/1'/0'/0/0` |
| P2TR（仅 key-path） | `m/86'/0'/0'/0/0` | `m/86'/1'/0'/0/0` |
| P2PKH | `m/44'/0'/0'/0/0` | `m/44'/1'/0'/0/0` |

设备用 rust-bitcoin 派生三把独立子钥，按对应类型匹配标准输入和识别 `SELF`。自定义脚本的 ECDSA `@sig:` 可指定 BIP84 或 BIP44 压缩公钥。BIP86 的 `Public Key` 为内部 x-only 公钥，`Tweaked Public Key` 为输出 x-only 公钥。网页、红外交易和补丁不指定路径，设备不探测其他地址。切换路径后需重新解锁。参见[设备操作](pico/MANUAL.md)。

用 `hdaddr` 离线核对地址和路径。例如，`--account 2 --change 1 --index 7` 对应主网 P2WPKH 路径 `m/84'/0'/2'/1/7`。

**仅在可信的离线环境中操作密钥。** `hdaddr` 会输出种子和私钥。命令行参数也可能出现在 shell 历史记录或进程列表中。

### MetaMask 和 OKX 的第二个账户

在一次手机钱包实测中，**MetaMask（小狐狸）新增账户时递增了 `Account`，OKX Wallet 递增了 `Index`**。两边都选了比特币主网的原生隔离见证地址（P2WPKH）。测试时两个钱包各用一组助记词，分别按收款地址核对路径。下表只记录这次观察，其他版本或地址类型需另行核对。

| 钱包界面 | 收款路径 | Pico 的 Account / Change / Index |
|---|---|---|
| 两款钱包的第一个账户 | `m/84'/0'/0'/0/0` | `0 / 0 / 0` |
| MetaMask 第二个账户 | `m/84'/0'/1'/0/0` | `1 / 0 / 0` |
| OKX 第二个账户 | `m/84'/0'/0'/0/1` | `0 / 0 / 1` |
| OKX 第三个账户 | `m/84'/0'/0'/0/2` | `0 / 0 / 2` |

[BIP84](https://bips.dev/84/) 沿用 [BIP44](https://bips.dev/44/) 的账户和地址层级。按这个层级看，表里的两个“第二个账户”分别是**账户 1 的第一个收款地址**和**账户 0 的第二个收款地址**。因此，即使使用相同的助记词和口令，第一个地址对得上，也不能据此推断第二个地址相同。

可以用 BIP84 的公开测试助记词（11 个 `abandon` 加 `about`，空口令）在 Pico 上复现这个区别。保持 `Change = 0`，将 `Account` 和 `Index` 分别设为 `1`、`0` 时，P2WPKH 地址为 `bc1qku0q…fnjmfz`。改为 `0`、`1` 后，地址为 `bc1qnjg0…erkf9g`。请勿向公开测试地址转账。

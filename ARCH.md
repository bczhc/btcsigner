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
- [Web 草稿](web/src/utils/drafts.ts)默认按网络保存在 `sessionStorage`，可改用 `localStorage` 或关闭。快照保存编辑器和本轮签名前的原始交易，排除 WIF 与广播框。恢复时提取新增签名并调用 `apply_sig_patch` 重新核验，核对合并结果后重建输入 ID 到原模板的映射。缓存内容不具备来源认证，仍需在设备上核对交易。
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
hdaddr <words> [--salt <s>] [--network mainnet|testnet4]
seed2addr <words> [--passphrase <p>] [--network mainnet|testnet4]
```

签名器支持多次传入 `--key` 或 `--key-file`。`--partial` 输出保留未填槽的 JSON。注意命令行参数、终端输出和历史记录可能暴露密钥，恢复操作应在可信离线环境中进行。

**Pico 的派生约定与普通 HD 钱包不同。** 使用 12 个英文 BIP39 单词和原始口令，按 BIP39 以 PBKDF2-HMAC-SHA512 派生 64 字节 seed（2048 轮，盐为 `mnemonic` 加口令），直接使用 `seed[0..32]` 作为 secp256k1 私钥。用 `seed2addr` 恢复并核对 P2WPKH、P2TR 或 P2PKH 地址。`hdaddr` 走 BIP84 路径，不能代替此流程。空口令和不同口令会得到不同的地址。

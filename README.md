# btcsigner

## Pico 冷钱包（`pico/`）

另见[说明书](pico/MANUAL.md)。

Raspberry Pi Pico（RP2040）上的无网冷端：`no_std` Rust + embassy-rp，128×64 SSD1306 OLED，
红外接收 + USB CDC（调试）+ 直键莫尔斯电键。

- **接收**：GP5 收未签名交易（红外帧协议见下）；签名前依次核对 SHA-256、输入/输出与匹配统计、金额与手续费（溢出或输出大于输入直接拒绝）。
- **管理key**：GP9 直键按莫尔斯敲 12 词 BIP39 助记词加 key（录入完成校验 4-bit BIP39 checksum，敲错可按 BACK 保留已输单词回改），仅将助记词词表索引持久化到 flash 最后一扇区（最多 8 把）；每次开机均为锁定状态，在 Key Manager 中选中某把 key 后按 OK 输入 BIP39 passphrase（可为空，最长 128 字符）方在 RAM 派生出私钥，掉电自动清零；删除需在详情页按 NEXT 后再连按 3 次 NEXT 确认。
- **签名**：只签 P2WPKH / P2PKH，按每个输入的 `prevScriptPubKey` 自动匹配 RAM 中已解锁的 key；匹配不上报「key not found」而不瞎签。
- **输出**：签名结果以 **QR 分片**轮播输出（手机扫），同时 USB CDC + defmt RTT 各打一份（调试用）。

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

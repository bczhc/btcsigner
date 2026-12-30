# btcsigner-pico（RP2040 硬件冷钱包）

Raspberry Pi Pico（RP2040）上的无网 Bitcoin 冷钱包：`no_std` Rust + `embassy-rp`，128×64 SSD1306 OLED，红外接收 + QR 分片输出 + 直键莫尔斯电键（运行时不启用 USB，仅 GP4 用于进 BOOTSEL 刷机）。

核心交易模型与签名逻辑直接复用 [`../crates/btcsigner-core`](../crates/btcsigner-core)，与 Host CLI 和 Web 热端保持完全一致的 JSON 契约和签名结果。

- 非开发者使用说明书：[`MANUAL.md`](./MANUAL.md)
- 引脚接线：[`PINMAP.md`](./PINMAP.md)
- Flash 扇区布局：[`FLASH.md`](./FLASH.md)

## 功能概览

- **收（IR）**：GP5 接收未签名交易 JSON（NEC 红外分包协议见下）；签名前在屏幕依次核对 SHA-256、输入/输出与匹配统计、总金额与矿工费（溢出或输出大于输入直接拒绝）。
- **管 key（Morse + Per-key Passphrase）**：
  - 通过 GP9 直键按莫尔斯（20 WPM）录入 12 词 BIP39 助记词（录入完成校验 4-bit BIP39 checksum，输错可按 BACK 保留已输词回改）。
  - 长按 BACK 进入 `TOOLS` 可调整并持久化保存设备设置到独立的 8 KiB 设置区（主网与 Testnet4 共用）：`Morse Gap`（字符停顿间隔 180~1200 ms，默认 480 ms）、`Brightness`（OLED 5 档亮度，默认 `NORMAL`）、`OLED Refresh`（OLED 面板扫描刷新率 ~70/~105/~125/~150 Hz，默认 ~105 Hz）、`Screen Off`（闲置息屏 1~30 min，默认 2m）、`Auto Lock`（闲置自动上锁 1~60 min，默认 5m）。
  - Flash 末尾 16 KiB 分给主网和 Testnet4，每网各有两个 4 KiB 扇区轮换保存最多 8 组助记词及路径，使用 SHA-256 校验。切网会重新上锁。口令及派生私钥仅在内存中使用。
  - 每个槽位支持 BIP84、BIP86 和 BIP44。账户、分支和索引默认全 0，在 `Derivation` 中修改。**旧版地址不会自动迁移，首次持久保存会替换当前网络的旧列表**。升级前请备份并阅读 [FLASH.md](FLASH.md)。
  - 解锁后选地址类型，再选地址、公钥或路径。按 OK 切换文字与二维码。删除时从 `Key options` 选择 `Delete key`，再连按 3 次 NEXT 确认。
- **签**：支持 P2WPKH、P2PKH、P2TR key path 和 P2SH / P2WSH 系列 `@sig` 模板。签名和透传规则见[架构说明](../ARCH.md)。
- **出（QR）**：签名结果以 **QR 分片**轮播输出（配合 `../pico-android-helper/` 扫码重组），不开启 USB 数据枚举。

## 按键（低电平有效）

- **GP1（BACK）**：返回 / 取消；Idle 界面长按 0.8s 进入 Tools，在首项切换 `mainnet` / `testnet4`。
- **GP2（OK）**：确认；Idle 界面长按 0.8s 清零内存秘密并软重启（快速锁定所有已解锁 key）。
- **GP3（NEXT）**：切换 / 下一步。
- **GP4（BOOTSEL）**：重启进入 RP2040 BOOTSEL 刷机模式。
- **GP9（莫尔斯键）**：直键输入（`----` 退格、`........` 清空当前词或 passphrase）。

## 构建与刷机

必须在 `pico/` 目录内执行（依赖 `pico/.cargo/config.toml` 中的 `thumbv6m-none-eabi` 与 `flip-link` 配置）：

```sh
cd pico
cargo build --release --bin signer
./flash-pico target/thumbv6m-none-eabi/release/signer
```

## 配合 Android 热端（`../pico-android-helper/`）

手机端 companion App（包名 `pers.zhc.android.picohelper`，应用名「Pico Signer Helper」）：

- **发送未签名交易（IR）**：将紧凑 JSON 按 31 字节分包通过手机红外发射给 Pico。
- **扫描签名（QR）**：扫描 `BTC1` 或 `BTCP1` 分片，按片号重组并校验后输出交易 Hex 或签名补丁。

```sh
cd pico-android-helper
./gradlew assembleDebug   # APK: app/build/outputs/apk/debug/app-debug.apk
```

## 线协议（热 ↔ 冷）

### 红外（手机 → Pico，未签名交易）

NEC 38 kHz，9ms/4.5ms 引导，560/1690 µs 数据位。消息按 31 字节分包（上限 255 包 / 7905 字节），每帧：

```text
[seq(1)] [data(≤31)] [sha256(seq+data) 前 4 字节]
```

`seq=0` 是头帧，`data` 只含 1 字节 = 总批数。帧间留 100ms 让接收端识别帧边界。

### QR（Pico → 手机，签名交易）

每个 QR 为纯 ASCII：

```text
BTC1<i>/<n>/<sha16>/<HEX>
BTCP1<i>/<n>/<sha16>/<HEX>
```

- `BTC1` 表示完整交易，`BTCP1` 表示签名补丁。
- `<i>/<n>`：片号（1 起）/ 总片数。
- `<sha16>`：`SHA256(完整交易或补丁字节)` 前 8 字节的大写 hex（每片相同）。
- `<HEX>`：本片数据大写 hex（每片 100 字节 = 200 hex 字符）。

手机按片号拼回 hex → 解码 → 计算 SHA-256 前 8 字节 → 比对 `<sha16>`，一致后使用。

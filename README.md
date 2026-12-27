# btcsigner

极简开源的 Bitcoin 交易构造、桌面模拟与离线硬件冷签工具集，全栈共享 `no_std` 核心库（`btcsigner-core`），完整支持：

- **标准输入签名**：**P2WPKH**（SegWit v0）、**P2TR**（Taproot Key-Path Schnorr）、**P2PKH**（Legacy）
- **自定义脚本与多签**：**P2WSH**、**P2SH**、**P2SH-P2WSH**、**P2SH-P2WPKH**（通过 `@sig:<pubkey>[:<sighash>]` 模板占位符自动签名），以及 **P2A（Pay-to-Anchor）** 与其他任意输入的手动满足/透传
- **并行冷签补丁（`BTCP1`）**：多签参与者可按任意顺序独立离线签名，仅回传紧凑的签名补丁（带 64 位交易骨架指纹 `tx_fp8` 防篡改），在热端/Web 端自动合并出可广播交易

---

## 项目组成

| 目录 | 说明 |
|---|---|
| `crates/btcsigner-core/` | `no_std + alloc` 共享核心：交易模型、脚本解析/构造、RFC6979/Schnorr 签名、`BTCP1` 签名补丁编解码与合并 |
| `crates/btcsigner-pico-app/` | 平台无关的硬件冷钱包状态机与 128×64 OLED UI（RP2040 固件与 PC 模拟器复用同一套代码） |
| `pico/` | RP2040（Raspberry Pi Pico / Embassy）离线冷钱包固件薄壳 |
| `crates/pico-sim/` | 桌面 SDL2 硬件模拟器，支持自定义配置/多笔 Demo TX 播放列表与无头 `--script` 硬件驱动（按钮/莫尔斯/38 kHz NEC 红外/截图） |
| `crates/btcsigner-wasm/` + `web/` | Vue 3 + TypeScript + WASM 网页版交易构造器、脚本构造器、热签测试与 `BTC1`/`BTCP1` 回填核对广播工具 |
| `src/` | 宿主机离线 CLI 工具集：`btcsigner`、`keygen`、`bip39`、`seed2addr`、`wif2addr`、`hdaddr`、`utxo2json` |
| `pico-android-helper/` | Android Material 3 伴侣应用：扫描冷钱包分片二维码（`BTC1`/`BTCP1`）与 38 kHz NEC 红外发送/精准批次补发 |

---

## 构造（Web 应用）

使用 Web 应用（`web/` 目录下，部署在 <https://bczhc.github.io/btcsigner>）构造、核对与广播交易：

<img src="https://image.lceda.cn/oshwhub/pullImage/6189ca0ffede4f6e8271c4ce96d9dbe1.png" width="800" />

主要能力：
- 支持 **Mainnet** 与 **Testnet4**，启动不主动外连 API，并提供「离线模式」一键禁用所有外部网络请求；
- 自动估算 vsize / 矿工费 / 找零（自动跳过 OP_RETURN 与 P2A 锚点），内置高手续费、高额 P2A、烧币 OP_RETURN、非 `SIGHASH_ALL` 及非零 `lockTime` 风险提示；
- 内置可视化 **P2SH / P2WSH 脚本构造器** 与 `@sig:` 多签占位符编辑；
- 支持冷签紧凑 JSON / 二维码导出、内存热签，以及 `BTC1` 完整交易 Hex 与 `BTCP1:` 签名补丁的自动识别、并行合并、草稿输入/输出比对与一键广播。

---

## 签名

可以在 Web 应用或 Host CLI（`btcsigner`）中签名，或将未签名 JSON 通过红外发送到硬件冷钱包签名。

### 硬件签名器（RP2040 / Pico）

两个界面展示：

<table>
  <tr>
    <td><img height="400" src="https://image.lceda.cn/pullimage/wPmLnIADt0IzG6xKY76Q82O6cwWjixt5RFXIiZQJ.jpeg"/></td>
    <td><img height="400" src="https://image.lceda.cn/pullimage/A5fqAKzJhmadTZNzXKSf0GcrahMsMAf1VBFK2UlN.jpeg"/></td>
  </tr>
</table>

完整 Pico 使用说明书见：[pico/MANUAL.md](pico/MANUAL.md)

简短使用流程：

1. **录入或离线生成密钥**：可通过莫尔斯电键录入 12 词 BIP39 助记词（支持候选词联想与 `OK=FILL` 快速填充），或在主页长按 `BACK` 打开 `TOOLS → Key Generator` 结合 **RP2040 ROSC 环振噪声 + 5 通道 12-bit ADC 热/电源纹波噪声 + 莫尔斯电键自由敲击微秒抖动**离线生成助记词（屏幕实时可视化 16×16 熵池矩阵、硬件健康胶囊与敲击时序波形，含双词抄写抽查，可选存 Flash 或 `RAM only` 临时密钥）。助记词默认锁定，每次开机需输入 BIP39 口令（Passphrase）解锁派生私钥；口令永不落盘。
2. **逐页核对与冷签**：通过安卓伴侣应用（`pico-android-helper/`）用 38 kHz NEC 红外将交易 JSON 发给 Pico（支持断帧/坏帧精准批次补发）。冷钱包依次展示 **SHA-256 校验码 → 输入/输出摘要 → 非 ALL SigHash / LockTime 告警 → 逐条输出核对（含 `SELF`/`EXT` 归属、P2A、OP_RETURN 烧币告警）→ 高手续费告警 → 最终金额确认**，确认后执行签名并输出 `BTC1`（完整交易）或 `BTCP1`（轻量签名补丁）二维码。
3. **自动休眠与上锁**：闲置 2 分钟自动息屏（任意按键唤醒并吞键，杜绝黑屏误签），闲置 5 分钟自动清空内存私钥与临时密钥。

板子的背面完全空白（全铺铜）。可以放自己喜欢的 PCB 艺术画，确保几个打孔在 GND 网络即可。

---

## 桌面模拟器与构建验证

```bash
# 运行全部 Rust 单元测试与双 Pico 并行多签集成测试
cargo test

# 启动桌面 SDL2 模拟器（内置 6 笔示例交易，支持 T / 1..9 / I 切换注入、Z 快进休眠时钟）
cargo run -p pico-sim -- --demo

# 无头脚本驱动（真实按键去抖、20 WPM 莫尔斯、38 kHz NEC 红外脉冲与 PNG 截图）
cargo run -p pico-sim -- --config crates/pico-sim/demos/demo-config.json --script <script.txt>

# 编译 RP2040 硬件固件
(cd pico && cargo build --release --bins)

# 编译 Web WASM 与前端产物
(cd web && npm run build:wasm && npm run build)

# 运行 Android 协议单元测试与构建 Debug APK
(cd pico-android-helper && ./gradlew testDebugUnitTest assembleDebug)
```

---

## 安全说明

- **离线逐条核对**：128×64 屏幕已支持逐条展示每笔输出的完整地址、金额、归属标识（`SELF`/`EXT`）及高危告警（高手续费、高额 P2A、烧币 `OP_RETURN`、非 `SIGHASH_ALL`、`nLockTime`），仍建议结合回填热端后的二次解码核对形成双重保险。
- **物理防提取依赖口令**：持久化助记词存储在 Pico 闪存中，物理接触设备理论上可读取闪存；因此持久钥匙的资产安全核心依赖足够强度的 BIP39 口令（Passphrase），高敏感临时场景也可选择 `RAM only` 模式。
- **独立非标准私钥派生**：私钥派生直接截取 512 位 BIP39 Seed 的前 32 字节作为 secp256k1 私钥，不经 BIP32/BIP44 路径，与其他钱包软件不互通。

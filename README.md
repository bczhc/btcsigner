# btcsigner

极简开源的 Bitcoin 交易构造、桌面模拟与离线硬件冷签工具集，全栈共享 `no_std` 核心库（`btcsigner-core`），完整支持：

- **标准输入签名**：**P2WPKH**（SegWit v0）、**P2TR**（Taproot Key-Path Schnorr）、**P2PKH**（Legacy）
- **自定义脚本与多签**：**P2WSH**、**P2SH**、**P2SH-P2WSH**、**P2SH-P2WPKH**（通过 `@sig:<pubkey>[:<sighash>]` 模板占位符自动签名），以及 **P2A（Pay-to-Anchor）** 与其他任意输入的手动满足/透传
- **并行冷签补丁（`BTCP1`）**：多签参与者可按任意顺序独立离线签名，仅回传紧凑的签名补丁。Web 用 64 位 `tx_fp8` 匹配草稿，逐条验证新增签名和 sighash，集齐后组装交易。透传数据仅比对字节，仍需核对脚本和链上状态。

---

## 项目组成

| 目录 | 说明 |
|---|---|
| `crates/btcsigner-core/` | `no_std + alloc` 共享核心：交易模型、脚本解析/构造、RFC6979/Schnorr 签名、`BTCP1` 签名补丁编解码与合并 |
| `crates/btcsigner-pico-app/` | 平台无关的硬件冷钱包状态机与 128×64 OLED UI（RP2040 固件与 PC 模拟器复用同一套代码） |
| `pico/` | RP2040（Raspberry Pi Pico / Embassy）离线冷钱包固件薄壳 |
| `crates/pico-sim/` | 桌面 SDL2 硬件模拟器，支持自定义配置/多笔 Demo TX 播放列表与无头 `--script` 硬件驱动（按钮/莫尔斯/38 kHz NEC 红外/截图） |
| `crates/btcsigner-wasm/` + `web/` | Vue 3 + TypeScript + WASM 网页版交易构造器、脚本构造器、热签测试与 `BTC1`/`BTCP1` 回填核对广播工具 |
| `src/` | 宿主机离线 CLI 工具集：`btcsigner`、`keygen`、`bip39`、`wif2addr`、`hdaddr`、`utxo2json` |
| `pico-android-helper/` | Android Material 3 伴侣应用：扫描冷钱包分片二维码（`BTC1`/`BTCP1`）与 38 kHz NEC 红外发送/精准批次补发 |

---

## 构造（Web 应用）

使用 Web 应用（`web/` 目录下，部署在 <https://bczhc.github.io/btcsigner>）构造、核对与广播交易：

<img src="https://image.lceda.cn/oshwhub/pullImage/6189ca0ffede4f6e8271c4ce96d9dbe1.png" width="800" />

主要能力：
- 支持 **Mainnet** 与 **Testnet4**，启动不主动外连 API，并提供「离线模式」一键禁用所有外部网络请求；
- 自动估算 vsize / 矿工费 / 找零（自动跳过 OP_RETURN 与 P2A 锚点），内置高手续费、高额 P2A、烧币 OP_RETURN、非 `SIGHASH_ALL` 及非零 `lockTime` 风险提示；
- 内置可视化 **P2SH / P2WSH 脚本构造器** 与 `@sig:` 多签占位符编辑。原始脚本无法识别时会提示转发风险，可在原输出上封装脚本。封装会改变锁定条件，请保存原脚本并核对新地址。OP_RETURN 与 P2A 不能设为找零。
- 「交易概览」中拖动 ⠿ 或聚焦手柄后按上下键，分别调整输入与输出顺序。找零跟随原输出。本次合并的签名会在确认后撤销，透传数据需自行核验。使用 `SIGHASH_SINGLE` 时尤其要复核相同序号的输入和输出。
- 支持冷签紧凑 JSON / 二维码导出、内存热签，以及 `BTC1` 完整交易 Hex 与 `BTCP1:` 签名补丁的自动识别、并行合并、草稿输入/输出比对与一键广播。

### 从钱包导入 PSBT

先选 Mainnet 或 Testnet4，打开 **导入 → PSBT**，粘贴 Base64 或选择二进制 `.psbt` 文件、Base64 文本文件。点击「载入编辑器」会替换所选网络的草稿。转换在浏览器本地完成，支持离线模式。文件和粘贴后解码的二进制数据上限均为 4 MiB。

- 支持未签名的 [PSBT v0](https://bips.dev/174/)，输入可混用 P2PKH、P2WPKH 和无脚本树的 P2TR 密钥路径。保留交易版本、锁定时间、输入输出顺序、sequence、签名范围、输出金额和脚本。
- P2PKH 需提供完整前序交易且不能带 Witness UTXO。P2WPKH 与 P2TR 可提供其中一种或两种。提供完整前序交易时会核对 TXID 和输出索引，两份数据同时存在时还会核对金额与脚本。
- 已有签名、已填最终解锁数据、复杂输入脚本、无法识别的全局或输入扩展字段会导致导入失败，当前草稿保持不变。

请在 Pico 上自行选择派生路径，逐项核对收款和找零输出。网页仅将转换出的交易草稿交给现有签名流程，不保存原 PSBT，也不把签名写回 PSBT。签名后可在网页核对并广播。

### 核对链上数据

网页和 `utxo2json` 拉取交易时会重新计算 TXID。按地址追加输入时，网页还会逐笔核对所选输出的金额和锁定脚本。按 TXID 导入并勾选重签时，网页从每个输入指向的原交易读取金额与脚本。任一项拉取或核对失败，整批不写入草稿。修改已有输入的 TXID 或输出序号会清空对应的金额与脚本，需要重新拉取或填写。这些操作会向所选 API 请求相关交易，无法证明它们已确认或仍未花费。

广播时网页会比对 API 回执与本地 TXID。若回执不匹配，交易仍可能已经发出，请按本地 TXID 查询。

### 网页草稿

草稿自动长期保存在本机浏览器的 `localStorage`，刷新或重新打开网页时自动恢复。主网和测试网各存一份，「新建」清除当前网络的草稿。请避免多个标签页同时编辑同一网络的草稿。浏览器拒绝写入时，请及时导出。

草稿包含未填完的表单、费率、找零、脚本和合并的签名。恢复会重新核验本次合并的签名，失败则退回合并前草稿。切网会撤销当前网络本轮合并的签名。热签 WIF、回填框和未填入交易的弹窗内容不保存。**浏览器存储是明文**，交易关联、解锁脚本或 witness 可能含敏感数据，请避免在共用设备上编辑敏感交易。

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

**密钥恢复**　Pico 按 BIP84、BIP86、BIP44 分别生成 P2WPKH、P2TR 和 P2PKH 地址。默认账户、分支、索引都是 0，可在设备的 `Derivation` 中调整。用离线 `hdaddr` 核对，详见[派生规则](ARCH.md#命令行和密钥恢复)。

可用以下公开样例在空设备上核对，切勿向样例地址转账。输入 11 个 `abandon` 和最后一个 `about`，口令依次为小写 e、空格、大写 T、两个空格。屏幕末尾应显示 `e T__`。主网默认路径 `m/84'/0'/0'/0/0` 的 P2WPKH 地址应为 `bc1qpvh094666dut3a6k53fnx6agmfqvn7flvqag7k`。

在 `KEY MANAGER` 选中密钥，锁定详情按右键 `MENU`，已解锁时选择 `Key options`。可编辑 24 字符的公开备注，选中长备注时自动滚动。输入备注或口令时，短按右键插入空格，长按切换大小写。末尾空格在编辑时显示为 `_`。`Show words 1+2` 可临时查看前两词以核对纸质备份。详见[钥匙管理说明](pico/MANUAL.md)。

主页长按左键进入 `TOOLS`，可调节并持久化保存 `Morse Gap`（莫尔斯停顿间隔）、`Brightness`（OLED 亮度）、`OLED Refresh`（OLED 扫描刷新率）、`Screen Off`（息屏时长）与 `Auto Lock`（自动上锁时长）。按中键保存，两个网络共用，重启后保留。菜单底部另附 **`Arcade`** 子菜单，内置 10 款 128×64 像素小游戏与硬件玩具（小恐龙跑酷、莫尔斯太空侵略者、Flappy Bit、打砖块、贪吃蛇、康威生命游戏、3D 甜甜圈/立方体/星空、硬件真随机骰子与易经六十四卦、真 SHA-256d Midstate 玩具矿机、3D 峡谷飞行射击 `3D StarRun`），绝不写入 Flash 且严格遵守息屏与自动上锁，详见 [pico/MANUAL.md](pico/MANUAL.md)。

简短使用流程：

1. **录入或离线生成密钥**：可通过莫尔斯电键录入 12 词 BIP39 助记词（支持候选词联想与 `OK=FILL` 快速填充），或在主页长按 `BACK` 打开 `TOOLS → Key Generator` 结合 **RP2040 ROSC 环振噪声 + 5 通道 12-bit ADC 热/电源纹波噪声 + 莫尔斯电键自由敲击微秒抖动**离线生成助记词（屏幕实时可视化 16×16 独立哈希预览、硬件健康胶囊与敲击时序波形，含双词抄写抽查，可选存 Flash 或 `RAM only` 临时密钥）。助记词默认锁定，每次开机需输入 BIP39 口令（Passphrase）解锁派生私钥；口令永不落盘。
2. **逐页核对与冷签**：通过安卓伴侣应用（`pico-android-helper/`）用 38 kHz NEC 红外将交易 JSON 发给 Pico（支持断帧/坏帧精准批次补发）。冷钱包依次展示 **SHA-256 校验码 → 输入/输出摘要 → 非 ALL SigHash / LockTime 告警 → 逐条输出核对（含 `SELF`/`EXT` 归属、P2A、OP_RETURN 烧币告警）→ 高手续费告警 → 最终金额确认**，确认后执行签名并输出 `BTC1`（完整交易）或 `BTCP1`（轻量签名补丁）二维码。
3. **自动休眠与上锁**：闲置 2 分钟自动息屏（任意按键唤醒并吞键，杜绝黑屏误签），闲置 5 分钟自动清空内存私钥与临时密钥。

板子的背面完全空白（全铺铜）。可以放自己喜欢的 PCB 艺术画，确保几个打孔在 GND 网络即可。

---

## 桌面模拟器与构建验证

从仓库根目录运行[全量测试脚本](scripts/test-all.sh)。

```bash
./scripts/test-all.sh
```

脚本依次运行 Rust 工作区测试、Bitcoin Core regtest、编译全部 Pico 固件、构建网页并运行 Chromium 端到端测试、执行 Android Debug 和 Release 两套单元测试并构建 Debug APK，最后重新插桩运行宿主机测试以统计行覆盖率。任一步失败都会返回非零退出码。无需连接设备，不会刷机。测试只向本机隔离的 regtest 节点和模拟 API 提交交易。

首次运行前，准备好以下依赖。

- 将带钱包支持的 Bitcoin Core `bitcoind` 加入 PATH。CI 固定使用 29.0。测试会自行启动临时节点，无需配置或启动自己的节点。
- Rust 工具链、SDL2 开发库、`arm-none-eabi-gcc`、`flip-link`、Clang 和 `llvm-ar`。用 `rustup target add thumbv6m-none-eabi wasm32-unknown-unknown` 添加交叉编译目标。
- Node.js 22、npm、pnpm 9、`zbarimg`、Chromium 及与 `Cargo.lock` 匹配的 `wasm-bindgen-cli`。脚本会按锁文件安装网页依赖。浏览器路径见下方测试边界。
- JDK 17 或 21、Android SDK Platform 35。通过 `ANDROID_HOME` 或 `pico-android-helper/local.properties` 中的 `sdk.dir` 指定 SDK。
- Python 3.9 以上及兼容当前 Rust 工具链的 LLVM 覆盖率工具。推荐 `rustup component add llvm-tools-preview`。脚本优先采用手工设置的 `LLVM_PROFDATA` 和 `LLVM_COV`，随后查找 Rust 自带工具和系统工具。

### 单独运行各项检查

```bash
# 包含 WASM 的宿主机测试、CLI 和无头模拟器
cargo test --workspace --locked

# 普通 cargo test 将 regtest 标为 ignored。全量脚本和 CI 另行强制执行以下命令
cargo test --locked --test regtest_consensus -- --include-ignored

# 单独统计行覆盖率，使用上面安装的 llvm-tools-preview
PATH="$(rustc --print target-libdir)/../bin:$PATH" python3 scripts/coverage.py

# 启动桌面 SDL2 模拟器（内置 6 笔示例交易，支持 T / 1..9 / I 切换注入、Z 快进休眠时钟）
cargo run -p pico-sim -- --demo

# 无头脚本驱动（真实按键去抖、20 WPM 莫尔斯、38 kHz NEC 红外脉冲与 PNG 截图）
cargo run -p pico-sim -- --config crates/pico-sim/demos/demo-config.json --script <script.txt>

# 编译 RP2040 硬件固件
(cd pico && cargo build --locked --release --bins)

# 构建生产版 WASM 和网页，再用 Chromium 驱动端到端测试
(cd web && pnpm install --frozen-lockfile && pnpm run test:e2e)

# 在 Debug 和 Release 下分别重新运行 Android 协议单元测试，构建 Debug APK
(cd pico-android-helper && ./gradlew :app:testDebugUnitTest --rerun :app:testReleaseUnitTest --rerun :app:assembleDebug)
```

### 测试边界

- `scripts/coverage.py` 使用 Rust 插桩和 LLVM 统计根工作区 `src/` 与 `crates/*/src/` 的生产代码行，排除 tests 目录和文件末尾的内联测试模块。可用 `LLVM_PROFDATA` 和 `LLVM_COV` 指定工具路径。独立固件、Android、Vue 及浏览器中的 WASM 执行不计入这个百分比。
- 无头模拟器测试通过按键、莫尔斯及红外事件驱动共享状态机，覆盖丢包、坏帧、补发、签名和自动锁定。63 张界面截图检查是否能生成不同的 PNG，不检查每个像素的视觉正确性。Flash 另用模拟 NOR 注入断电和数据损坏。
- [Pico 回显测试](crates/btcsigner-pico-app/src/app/tests/display.rs)用固定的模拟采样和按键时序核对 12 个助记词的屏幕像素，保存、模拟重启、解锁后比对预期地址。另用公开样例在双网逐屏检查收款地址、金额、归属标签、P2A、数据预览和手续费，再解码签名结果核对 TXID 和输出。测试复用底层字形绘制，不测物理屏幕或真实熵质量。
- [Bitcoin Core 测试](tests/regtest_consensus.rs)在临时 regtest 节点上创建 UTXO，覆盖 15 组场景。部分场景检查内存池接受或拒绝，其他场景还会挖块并检查确认数。节点验证交易规则，收款意图仍需本人核对。
- [浏览器测试](web/tests/e2e.mjs)需要 SDL2、`zbarimg`、Chromium、Rust 的 `wasm32-unknown-unknown` 目标及与 Cargo.lock 对应的 wasm-bindgen CLI。可设置 `CHROMIUM_PATH`，或在 web 目录执行 `pnpm exec playwright install chromium`。测试使用公开演示密钥，浏览器仅访问本机服务。测试最多启动三个独立的 Pico 模拟器签名，由 `zbarimg` 从 OLED 截图逐页解码 `BTC1` 或 `BTCP1`。组装后回填网页，广播测试仅访问本机模拟服务。
- 真机验收需要在无资金的测试设备检查红外收发、按键去抖、OLED 扫码、ROSC/ADC 健康状态与断电重启。Android 单元测试只覆盖协议，不驱动相机或红外硬件。

### 网页与 Pico 联动测试

| 场景 | 检查内容 |
|---|---|
| 标准输入 | 同笔混用 P2WPKH、P2TR key path 和 P2PKH。覆盖 Taproot DEFAULT，以及 ALL、NONE、SINGLE 分别带或不带 ANYONECANPAY |
| 自定义脚本 | P2WSH、P2SH、P2SH-P2WSH、P2SH-P2WPKH、自动补入 redeemScript、不同槽位的 sighash 和 OP_CODESEPARATOR |
| 签名者 | 一把密钥签两槽、同机双密钥、三选二的 AB / AC / BC、三人全签、正逆序合并、先后接力、热签与冷签互相接力 |
| 整笔交易 | 单笔七种输入、三台模拟器共十份签名。故意损坏多条目补丁的最后一条，检查前面几条也没有写入草稿 |
| 编辑与恢复 | 未完成表单刷新、跨标签页持久化、损坏签名回退、重新合并、原始脚本封装、鼠标与模拟触摸拖动、键盘排序 |
| 操作与异常 | 红外丢包和坏帧补发、逐页核对输出、锁定时间和高费告警、缺少匹配密钥、补丁重放、策略不符、草稿变动后的广播限制 |

联动测试从网页导入 JSON 或 PSBT 开始。模拟器用公开演示密钥签名，成功组装的交易连同 witness 逐字节与 CLI 结果比较。CLI 与网页、Pico 共享签名核心，可发现各端处理差异，但不能独立证明脚本满足共识规则。透传样例只验证字节保留。测试不需要 Android 设备或链上 UTXO。

---

## 安全说明

完整的安全评估、与商业硬件签名器的能力对照、硬件限制及个人长期囤币建议见：[SECURITY.md](SECURITY.md)。

- **分网存储**。主网和 Testnet4 各可持久保存 8 组助记词，切换网络会重新上锁。存储布局和断电恢复见 [FLASH.md](pico/FLASH.md)。

- **离线核对**。在 Pico 上逐笔核对输出地址、金额和归属标识（`SELF` / `EXT`），留意手续费、P2A 金额、`OP_RETURN` 销毁金额、签名范围和锁定时间。回填签名后，在网页上再次核对交易。
- **物理防提取依赖口令**：持久化助记词存储在 Pico 闪存中，物理接触设备理论上可读取闪存；因此持久钥匙的资产安全核心依赖足够强度的 BIP39 口令（Passphrase），高敏感临时场景也可选择 `RAM only` 模式。
- **地址管理**。设备只使用当前已解锁的路径签名，不自动扫描或轮换地址。请备份使用过的网络、完整路径和对应地址。

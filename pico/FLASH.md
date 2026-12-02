# Flash 布局

RP2040 内置 **2MB** flash（XIP，基址 `0x10000000`）。固件之外的空间**可以自由使用**，但注意：flash 擦/写期间会暂停 XIP（代码执行），必须用 embassy-rp 的 `Flash` API（内部 `in_ram` 处理，关中断执行），所以只能在**非实时**路径调用（比如加/删 key 时，不能在 IR 收帧的紧循环里）。

| 区域 | 偏移(相对 flash 起点) | 大小 | 用途 |
|------|----------------------|------|------|
| BOOT2 | 0x000000 | 256 B | 二级引导 |
| 固件 | 0x000100 | ~500 KB(可变，随编译) | 程序代码 |
| 空闲 | 固件之后 → 0x1FF000 | ~1.5 MB | 未使用 |
| **密钥区** | **0x1FF000** | 4 KB(1 扇区) | 助记词列表（持久化，最多 `MAX_KEYS` 个；不存 passphrase/私钥） |

## 密钥区格式（`src/storage.rs`）

```
0x1FF000 + 0..4          : magic "BTCM" (0x42 0x54 0x43 0x4D)
0x1FF000 + 4             : 助记词数量 (u8, 0..=MAX_KEYS)
0x1FF000 + 5..5+24*count : 每条 12 个 u16 小端 BIP39 词表索引 (0..2048)
```

- 擦除后 flash 为 `0xFF`，magic 不匹配（包括旧版 `"BTCK"` 裸私钥格式）= 视为「无密钥」。
- 写入：先 `blocking_erase` 整个 4KB 扇区，再 `blocking_write` `5 + 24*count` 字节。
- 开机 `load_keys` 读取助记词，全部处于未解锁状态；在 Key Manager 选中单条并输入 BIP39 passphrase 后才在 RAM 派生出私钥（掉电即清零）。

常量：`FLASH_SIZE = 0x200000`、`KEY_FLASH_OFFSET = 0x1FF000`、`SECTOR_SIZE = 4096`、`MAX_KEYS = 8`、`MNEMONIC_WORDS = 12`。

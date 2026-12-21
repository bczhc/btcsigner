# btcsigner

Bitcoin交易构造与离线签名工具集，支持P2WPKH和P2PKH两种标准输入，其他类型的输入可以手动满足/透传。

## 构造

使用一个Web应用（`web/`目录下，部署在<https://bczhc.github.io/btcsigner>）构造一笔交易。

<img src="https://image.lceda.cn/oshwhub/pullImage/6189ca0ffede4f6e8271c4ce96d9dbe1.png" width="800" />

## 签名

可以在Web应用中直接签名，或把JSON发送到硬件签名器上来签名。

### 硬件签名器

两个界面展示：

<table>
  <tr>
    <td><img height="400" src="https://image.lceda.cn/pullimage/wPmLnIADt0IzG6xKY76Q82O6cwWjixt5RFXIiZQJ.jpeg"/></td>
    <td><img height="400" src="https://image.lceda.cn/pullimage/A5fqAKzJhmadTZNzXKSf0GcrahMsMAf1VBFK2UlN.jpeg"/></td>
  </tr>
</table>

Pico程序和使用说明见：https://github.com/bczhc/btcsigner/blob/master/pico/MANUAL.md

简短使用流程：

1. 首次使用通过摩斯码（右下角触点）输入助记词来添加密钥。助记词是持久化存在pico中的，这些条目会被视为未解锁状态。只有在进一步对相应的条目输入了BIP39密钥后，才会执行私钥派生，此时视为已解锁状态。BIP39密钥不保留，每次开机后都要输入以解锁。
2. 在网页中构造完交易，导出JSON，并通过红外（使用支持红外功能的手机+专用的安卓程序`pico-android-helper/`）发送到pico上。在通过了校验后检查交易信息，确认无误后执行签名，可显示二维码。手机端软件扫描获取签名后的交易，再次验视确认无误后即可广播。

板子的背面完全空白（全铺铜）。可以放自己喜欢的pcb艺术画。确保几个打孔在GND网络即可。

### 安全说明

- 硬件签名器的屏幕不足以显示完整交易信息。交易的安全性需要依靠发回热端后的再次检查。
- 助记词保存在pico闪存中，即使不经开机理论上也可以直接dump出来。因此目前的设计下，密钥安全性仅靠BIP39密码来保证。
- 私钥派生使用非标准算法，直接截取512位BIP39 seed的前一半作为ECC私钥，不经BIP32路径。

---

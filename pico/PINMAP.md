# Pico 引脚分配 (PINMAP)

| GPIO | 功能            | 方向        | 说明                         |
|------|-----------------|-------------|------------------------------|
| GP1  | Btn1            | 输入(上拉)  | 上翻 / 返回 (navigate)       |
| GP2  | Btn2            | 输入(上拉)  | 确认 / OK（中间键）          |
| GP3  | Btn3            | 输入(上拉)  | 下翻 / 下一页 (navigate)     |
| GP4  | Btn-bootsel     | 输入(上拉)  | 复位进 BOOTSEL               |
| GP5  | IR Input        | 输入(上拉)  | 红外接收                     |
| GP6  | I2C SDA         | —           | SSD1306 数据线               |
| GP7  | I2C SCL         | —           | SSD1306 时钟线               |
| GP8  | IR Output       | 输出        | 红外发射                     |
| GP9  | Morse Key Input | 输入(上拉)  | 摩斯电键                     |

- **所有输入脚内部上拉**（低电平 = 按下/有效）。
- 当前 `signer.rs` 已接：GP1=返回/长按切网络、GP2=确认、GP3=下一页、GP4=bootsel、GP5=IR 接收、GP6/7=I2C OLED、GP9=莫尔斯电键。
- GP8（红外发射）仅在独立测试程序 `ir-send.rs` 中使用，`signer.rs` 通过 OLED QR 输出签名结果。

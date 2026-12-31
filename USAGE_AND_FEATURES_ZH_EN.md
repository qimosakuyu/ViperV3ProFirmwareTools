# ViperV3ProFirmwareTools 毒蝰 V3 Pro 固件解放与帧同步工具箱

> **2026-12-30 · 离线校验 / Offline only** · [本批文件与验证范围](OFFLINE.md) · [SHA-256](SHA256SUMS_OFFLINE.txt) · [JSON](offline-bundle.json)
> 未做真机刷写、掉电或恢复验收。仓库不分发厂商二进制。 / No device or recovery test; no vendor binaries.

> ViperV3ProFirmwareTools — Razer Viper V3 Pro Firmware Unlock & Frame Sync Toolkit

## 1. 仓库定位与硬件范围 / Overview & Hardware Scope

- **适用型号 / Supported Models**: Razer Viper V3 Pro（毒蝰 V3 Pro，USB 0x00C0 / 无线 0x00C1） / Razer Viper V3 Pro (USB 0x00C0 / Wireless 0x00C1)
- **光学传感器 / Optical Sensor**: Focus Pro 35K Gen-2 (PAW3950)
- **官方基线固件 / Stock Base Firmware**: v1.14.00_r2
- **配套仓库 / Companion Repo**: https://github.com/qimosakuyu/RazerConfig
- **开源协议 / License**: 自定义非商用与实质二次开发协议（可自用/改 UI/优化底层，严禁商用与原样搬运换皮，详见 LICENSE） / Non-Commercial & Substantive Derivative License (see LICENSE)

## 2. 功能详解（开/关对比 + 专业术语 + 大白话 + English）

### 2.1 本仓库实际固件能力（毒蝰 V3 Pro · PAW3950 · v1.17.00-r3c）

- **源码候选能力**：离线分析显示存在 0B:86 传感器寄存器访问与 nRF52840 GPIOTE/PPI/TIMER4 帧同步候选路径；最高 20,000 FPS 是参数/目标描述，不是实测性能或已验证设备能力。
- **配套驱动源码**：RazerConfig 包含 00C0/00C1 PID 分支与相关功能页代码；实体设备自动识别、固件接受与功能可用性均为 `NOT VERIFIED`。
- **English**: Source contains a candidate `0B:86` SPI path, nRF52840 GPIOTE/PPI/TIMER4 frame-sync implementation, and register presets labelled up to 20,000 FPS. Hardware acceptance, actual capture rate, timing, rollback, and RazerConfig compatibility are **NOT VERIFIED**.

### 2.2 PAW3950 硬件帧同步与高帧率预设 / PAW3950 Hardware Frame Sync & High-FPS Presets

- **开了有什么用（ON）**: 源码包含 nRF52840 帧同步命令及 PAW3950 帧率寄存器候选（标称最高 20,000 FPS）；设备是否接受、是否固定采样率及延迟/抖动变化均未实测。
- **关了有什么用（OFF）**: 源码提供关闭/原厂值候选；固件是否恢复原厂自适应策略、静止降帧行为及续航变化均未验证。
- **专业术语说明**: 源码涉及 `0B:86`、GPIOTE/PPI/TIMER4 及 PAW3950 寄存器组（`07:0x42` / `06:0x53` / `06:0x62`）；无线链路稳定性、相位漂移与峰峰值误差均未完成实测。
- **大白话说明**: 该选项旨在请求改变传感器采样/同步配置；原厂是否动态降帧、是否减少起步延迟、是否改善急停微调及是否增加耗电均未测量，不作手感或续航承诺。
- **English Guide**: Source includes candidate `0B:86` frame-sync operations and PAW3950 FPS register mappings (`07:0x42` / `06:0x53` / `06:0x62`). Device acceptance, actual capture rate, phase alignment, adaptive scaling, latency, and battery effects are **NOT VERIFIED**.

### 2.3 硬件移动同步 / Motion Sync (USB/RF Sync)

- **开了有什么用（ON）**: 源码包含 Motion Sync 采样同步候选；实体设备是否执行、是否降低采样抖动及轨迹变化均未测量。
- **关了有什么用（OFF）**: 源码选择异步采样候选；半个轮询周期仅为理想相位估算，不是端到端延迟实测。
- **专业术语说明**: 源码意图将 SPI 采样与 USB/RF 时钟对齐；锁相是否实际建立、拍频抖动是否降低及相位等待上限均未通过真机测量确认。
- **大白话说明**: 该选项旨在请求改变采样同步方式；跟枪平滑度、延迟差异及不同回报率下的体感均未实测，不提供游戏场景推荐。
- **English Guide**: Source requests sensor SPI sampling alignment to USB/RF polling. Hardware phase lock, jitter reduction, and end-to-end latency are **NOT VERIFIED**; half-period figures are theoretical estimates, not measurements.

### 2.4 禁用传感器休眠 / Disable Sensor Rest Mode

- **开了有什么用（ON）**: 源码请求设置 PAW3950 `00:40` bit7；实体设备是否接受、是否仍进入 Rest 状态及首帧唤醒延迟均未完成真机验证。
- **关了有什么用（OFF）**: 选择源码定义的原厂默认值；实际休眠条件、唤醒行为及无线续航变化尚未测量。
- **专业术语说明**: `0:0x40` bit7 被源码作为 Run/Rest 控制候选字段；状态机是否按预期响应及其对首帧延迟的影响均为 `NOT VERIFIED`。
- **大白话说明**: 该选项旨在请求改变传感器休眠状态；是否减少唤醒延迟、是否增加无线功耗及幅度均未实测，不承诺“秒拉”或具体续航损失。
- **English Guide**: **ON:** Requests a change to PAW3950 Run/Rest control (`0:0x40` bit7). Device acceptance, wake latency, Rest-state transitions, and battery effects are **NOT VERIFIED**. **OFF:** Selects the source-defined stock value; runtime behavior remains unverified.

### 2.5 直线修正 / Angle Snapping

- **开了有什么用（ON）**: 源码包含 PAW3950 `00:56` 直线修正寄存器候选；设备是否执行滤波及轨迹变化均未实测。
- **关了有什么用（OFF）**: 源码选择关闭候选值；是否输出未经其他固件处理的原始轨迹未验证，不作 FPS 使用推荐。
- **专业术语说明**: 源码映射 PAW3950 `00:56` 的 `0x0D/0x00` 候选值；传感器内部滤波算法与实际阈值行为未通过硬件验证。
- **大白话说明**: 该选项旨在请求改变直线修正设置；绘图效果、斜向轨迹变化及竞技影响均未测量，不作使用推荐。
- **English Guide**: Source maps PAW3950 angle-snapping candidates (`00:56 = 0x0D/0x00`). Hardware filtering and tracking effects are **NOT VERIFIED**; no raw-tracking or FPS recommendation is made.

### 2.6 波纹控制 / Ripple Control

- **开了有什么用（ON）**: 源码包含高 CPI 平滑候选；设备是否执行滤波、是否减少抖动及延迟代价均未测量。
- **关了有什么用（OFF）**: 源码选择关闭候选值；实际滤波路径与端到端延迟未验证，不承诺零滤波延迟或原始位移输出。
- **专业术语说明**: 源码包含高 CPI 平滑参数候选；滤波算法、窗口长度与滞后量均未通过硬件/时序测量确认。
- **大白话说明**: 该选项意在调整高 CPI 平滑；不同 DPI 下的抖动、轨迹和延迟效果均未测量，不提供 DPI 档位建议。
- **English Guide**: Source contains candidate high-CPI smoothing settings. Hardware filtering, jitter reduction, and latency are **NOT VERIFIED**; no DPI-specific recommendation is made.

### 2.7 CPI 降档控制 / CPI Downshift Control

- **开了有什么用（ON）**: 源码包含 PAW3950 `05:44` bit6 设置候选；是否抑制内部 CPI 降档、分辨率一致性是否变化均未实测。
- **关了有什么用（OFF）**: 源码选择默认值候选；实体设备是否执行原厂动态 CPI/功耗策略尚未验证。
- **专业术语说明**: 源码映射 PAW3950 `05:44` bit6；内部降档机制、切换阈值及灵敏度非线性均未通过硬件测量确认。
- **大白话说明**: 该选项旨在请求改变 CPI 降档控制；慢速微调是否存在换挡、是否改善一致性及功耗影响均未测量，不提供使用推荐。
- **English Guide**: Source maps a PAW3950 `05:44` bit6 candidate. Internal CPI downshift behavior, sensitivity linearity, and power effects are **NOT VERIFIED**.

## 3. 离线构建与验证边界 / Offline Build & Validation Boundary

> **仅限离线研究 / Offline research only**：本仓库没有独立真机刷写、功能读回、断电保持、无线稳定性、电池表现或官方恢复验收。生成的 Unlock/Rollback 文件均为离线研究候选，不是经验证的设备更新器。
> **不要运行候选 EXE，不要连接设备刷写、降级或恢复，不要执行 USB/HID 写操作。**
> Do not run generated candidates or use them to flash, downgrade, recover, or write to USB/HID devices.

- 允许范围：源码阅读、离线构建、静态分析、模拟测试、文件完整性与 SHA-256 校验。
- NOT VERIFIED：设备是否接受候选包、传感器实际帧率、同步效果、无线/电池表现、接收器实际状态及官方回滚效果。
- 源码中的 PID 分支或寄存器映射只证明存在相应代码，不证明实体设备自动识别或功能已经生效。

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

- **实际能力**: 0B:86 实时传感器寄存器读写 + nRF52840 GPIOTE/PPI/TIMER4 硬件帧同步（op=0x10/0x11/0x12，最高 20,000 FPS 传感器采样）+ 离线 Unicorn 全路径仿真 + 完整原版回滚包。
- **配套驱动**: RazerConfig v1.0.7+（自动识别 00C0/00C1 并解锁完整高级传感器页与帧同步页）。
- **English**: Live 0B:86 SPI register access + nRF52840 GPIOTE/PPI/TIMER4 hardware Frame Sync (up to 20,000 FPS sensor presets) + full rollback. Pair with RazerConfig v1.0.7+.

### 2.2 PAW3950 硬件帧同步与高帧率预设 / PAW3950 Hardware Frame Sync & High-FPS Presets

- **开了有什么用（ON）**: 开启 nRF52840 硬件帧同步（`op=0x10/0x11/0x12`）或 PAW3950 高帧率预设（最高 20,000 FPS）：固定传感器内部采样率并与无线发包时隙锁相，消除动态降帧带来的起步延迟与微抖。
- **关了有什么用（OFF）**: 关闭硬件帧同步并切回原厂帧率档：恢复传感器原厂自适应变频策略，静止或慢速移动时自动降帧省电，无线续航回到官方水平。
- **专业术语说明**: 通过 `0B:86` 控制 nRF52840 GPIOTE/PPI/TIMER4 硬件帧同步闭环，或写入 PAW3950 帧率寄存器组（`07:0x42` / `06:0x53` / `06:0x62`），在保持无线链路稳定的前提下降低采样相位漂移与峰峰值误差。
- **大白话说明**: 原厂鼠标为了省电，手慢下来时传感器会偷偷降帧，突然甩枪那一瞬间偶尔会有轻微滞后感。开了硬件帧同步或高帧率预设就是让传感器一直满血踩点出数，急停微调更脆；关了就更省电。
- **English Guide**: **Hardware Frame Sync / High-FPS ON:** Uses `0B:86` (`op=0x10/0x11/0x12`) nRF52840 GPIOTE/PPI/TIMER4 Frame Sync or PAW3950 FPS registers (`07:0x42` / `06:0x53` / `06:0x62`) to keep capture rate pinned up to 20,000 FPS and phase-aligned. **OFF / Stock:** Restores adaptive factory frame-rate scaling for maximum wireless battery life.

### 2.3 硬件移动同步 / Motion Sync (USB/RF Sync)

- **开了有什么用（ON）**: 开启 Motion Sync：传感器每次采样都对齐 USB/无线轮询节拍，微调和慢速跟枪的轨迹极其平滑均匀，消除采样与回报错位带来的微抖。
- **关了有什么用（OFF）**: 关闭 Motion Sync：传感器按自身自由频率出数，主机来查就直接拿最新值，理论极限延迟可少约半个轮询周期（8000Hz 下仅约 0.06ms，1000Hz 下约 0.5ms）。
- **专业术语说明**: 将光学传感器 SPI 帧采样周期与 USB SOF / 2.4GHz 射频发包时钟锁相，消除采样时钟与轮询时钟不同步导致的拍频抖动（Polling Interval Jitter），代价是引入不超过半个轮询周期的确定性相位等待延迟。
- **大白话说明**: 开了以后传感器踩着电脑节奏交作业，跟枪丝滑不抖；关了就是不等节拍直接抢跑，极客测试延迟略低一点点，但在 2K/4K/8K 回报率下这个延迟差几乎感觉不到，追求稳健跟枪建议开。
- **English Guide**: **ON:** Phase-locks sensor SPI sampling to USB/RF polling intervals, eliminating beat-frequency jitter for ultra-smooth tracking. **OFF:** Runs unsynchronized for ~0.5 poll period lower theoretical latency (0.5ms @ 1kHz, 0.06ms @ 8kHz) with slightly less uniform intervals.

### 2.4 禁用传感器休眠 / Disable Sensor Rest Mode

- **开了有什么用（ON）**: 开启禁用休眠：传感器永不进入 Rest1/Rest2/Rest3 低功耗降频态，架枪几秒不动再瞬间拉枪零唤醒延迟。
- **关了有什么用（OFF）**: 关闭禁用休眠（原厂默认）：鼠标静止片刻后自动降频休眠，大幅延长无线续航，轻微移动即可唤醒。
- **专业术语说明**: 置位光学传感器休眠禁止标志位（PAW3950 寄存器 0:0x40 bit7 对应 Run/Rest 休眠控制位），阻止内部状态机从 Run 态切入低帧率 Rest 态，彻底消除静止架点后的首帧唤醒延迟。
- **大白话说明**: 打狙架点不动时，原厂鼠标过一会儿会让传感器打个盹，突然出人拉枪那一下会慢半拍。开了禁用休眠就是让传感器一直瞪大眼睛不睡觉，架枪秒拉最跟手；代价是无线掉电会明显变快。
- **English Guide**: **ON:** Forces the sensor to stay in active Run mode (PAW3950 reg 0:0x40 bit7), eliminating wake-up lag after holding an angle stationary. **OFF (Stock):** Allows automatic Rest1/2/3 sleep states for much longer wireless battery life.

### 2.5 直线修正 / Angle Snapping

- **开了有什么用（ON）**: 开启直线修正：传感器内部算法会把接近水平或垂直的轻微手抖拉直，画直线、拉横向爆头线更稳。
- **关了有什么用（OFF）**: 关闭直线修正（FPS 推荐）：100% 输出真实手部微调轨迹，斜向微调和精细跟枪完全不被算法干预。
- **专业术语说明**: 使能光学传感器内部直线预测滤波器（PAW3950 寄存器 0:0x56 写入 0x0D，关闭为 0x00），对低幅值正交轴分量施加抑制阈值以拟合水平/垂直直线。
- **大白话说明**: 开了以后系统会帮你把歪一点的横线/竖线强行掰直，适合绘图或只拉纯水平线；但打 FPS 精细跟枪和斜着拉枪时会感觉被吸附发黏，竞技玩家默认关掉。
- **English Guide**: **ON:** Enables on-sensor straight-line prediction (PAW3950 reg 0:0x56 = 0x0D) to smooth out minor vertical/horizontal wobble. **OFF (Recommended for FPS):** Raw unmodified 1:1 tracking with zero line magnetism.

### 2.6 波纹控制 / Ripple Control

- **开了有什么用（ON）**: 开启波纹控制：对超高 DPI（如 6400+）下的高频光学噪点做平滑滤波，减少光标微小锯齿抖动。
- **关了有什么用（OFF）**: 关闭波纹控制（低中 DPI 推荐）：零滤波延迟，传感器原始位移直接输出，微调最干脆。
- **专业术语说明**: 启用传感器内部高 CPI 平滑滤波器以抑制超高分辨率下的抖动纹波，但会引入少量多帧均值平滑滞后。
- **大白话说明**: 只有你用超高 DPI 光标自己发颤时才需要开；平时用 400/800/1600/3200 DPI 的玩家务必关掉，关了才是最纯粹无延迟的原始手感。
- **English Guide**: **ON:** Smooths high-frequency jitter at very high DPIs (6400+), adding slight smoothing latency. **OFF (Recommended for 400–3200 DPI):** Zero smoothing, raw immediate sensor output.

### 2.7 CPI 降档控制 / CPI Downshift Control

- **开了有什么用（ON）**: 关闭/抑制 CPI 自动降档：防止传感器在特定低速或高 DPI 工况下内部切换分频档位，保证整个速度区间内分辨率与响应一致。
- **关了有什么用（OFF）**: 维持原厂 CPI 降档策略：保持雷蛇出厂默认的内部动态分辨率/功耗管理行为。
- **专业术语说明**: 控制光学传感器内部 CPI 动态降档/分频控制位（PAW3950 寄存器 5:0x44 bit6），抑制低速或过渡区间的内部档位切换引起的微小灵敏度非线性变化。
- **大白话说明**: 防止传感器在慢速微调时自己悄悄换挡导致手感忽快忽慢。追求极致一致手感的玩家建议禁用降档；日常使用保持原厂即可。
- **English Guide**: **Force Off / Disable Downshift:** Prevents internal sensor CPI divider shifts across speed transitions for uniform micro-adjustment feel (PAW3950 reg 5:0x44 bit6). **Stock:** Retains factory dynamic management.

## 3. 使用说明与离线构建 / Usage & Offline Build Guide

### 中文构建、刷写与回滚说明
1. **不分发预编译固件 EXE**：本仓库及 GitHub Releases 仅提供开源构建脚本与二进制差分补丁（不含雷蛇原厂闭源镜像）。请按 `README_ZH.md` 说明自行获取官方 `ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe` 后在本地离线构建目标固件与官方回滚包，并核对构建脚本输出的 SHA-256。
2. **关闭所有鼠标软件并有线直连**：刷写前请先完全退出 **Razer Synapse（雷云）**、**RazerConfig** 以及其他所有鼠标控制软件，避免占用 USB HID 通道；按更新器提示先关闭鼠标电源，再用随附 USB 线将鼠标直连电脑主板后置 USB 口（不要经过不稳定拓展坞）。
3. **只点右侧「鼠标」更新，严禁点左侧或接收器**：打开双设备更新器后，**只选择并点击右侧的鼠标本体进行更新，绝对不要点击左侧或无线接收器（Dongle）**（本项目补丁仅修改鼠标固件，接收器固件 100% 未动）；刷写过程中切勿拔线或断电。
4. **刷完直接关闭即可**：进度条走完 **1% → 100%** 并自动重启后，**无论界面显示「更新完成」还是重新退回「需要更新。」，都直接关闭更新器即可继续使用**（Unlock 包已同步更新内部版本号，正常应显示「更新完成」；**Rollback 官方回滚包**为保持原厂代码未改内部版本号，刷完退回「需要更新。」属正常现象）。
5. **验证与使用**：打开配套轻量驱动 **RazerConfig**（https://github.com/qimosakuyu/RazerConfig），修改任意高级传感器项并点击「应用」，看到底部提示「已回读确认」即代表解锁固件已生效（切勿仅凭固件版本号判断是否刷成功）。
6. **一键回滚官方原厂**：任何时候想恢复原厂固件，关闭所有鼠标软件后运行配套的 `Rollback` / `StockRollback` 官方回滚包，同样只刷鼠标端，进度走到 100% 重启后关闭更新器即可刷回离线校验一致的官方代码段（实机是否允许降级及恢复需自行验证）。

### English Offline Build, Flashing & Rollback Guide
1. **No Prebuilt Firmware EXEs Distributed**: This repository and GitHub Releases distribute open-source build scripts and binary diff patches only (no proprietary Razer firmware binaries). Follow `README.md` to obtain the official `ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe`, build the target updater and rollback package locally offline, and verify the SHA-256 output.
2. **Close all mouse software & connect wired directly**: Fully exit **Razer Synapse**, **RazerConfig**, and any other mouse utilities before flashing. Power the mouse off if prompted, then plug it directly into a motherboard rear USB port with the stock USB cable (avoid unstable USB hubs).
3. **Update the right-side Mouse tab ONLY — NEVER touch the left/Dongle side**: On dual-device updaters, **only select and update the mouse on the right; never click Update on the left/dongle side** (patches modify mouse firmware only; dongle firmware is 100% untouched). Never unplug during flashing.
4. **Close the updater once 100% finishes**: After progress runs **1% → 100%** and the mouse reboots, **close the updater regardless of whether it says "Update Complete" or loops back to "Update Required"** (The Unlock build bumps internal version bytes and should show "Update Complete"; the **Rollback** package keeps unmodified stock version bytes, so looping back to "Update Required" after rollback is normal.)
5. **Verify & configure**: Open **RazerConfig** (https://github.com/qimosakuyu/RazerConfig), apply an advanced sensor setting, and confirm readback verification succeeds (do not rely on the displayed firmware version alone).
6. **Stock Rollback**: To write offline-verified stock firmware sections (real-hardware downgrade/rollback unverified) at any time, close all mouse software, run the companion `Rollback` / `StockRollback` updater for the mouse only, and close the updater once 100% completes and the mouse reboots.

> **验证说明 / Verification Notice**: 当前所有构建、反汇编、Unicorn 仿真测试及字节校验均在离线环境完成，`physical_confirmation: false`（未做实机刷写与实机回滚确认）。 / All builds, disassembly checks, Unicorn emulation tests, and byte audits are performed strictly offline (`physical_confirmation: false`; neither flashing nor rollback has been confirmed on physical hardware).

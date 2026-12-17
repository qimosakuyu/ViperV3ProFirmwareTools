# Viper Firmware Tools

**仅适用于毒蝰 V3 Pro（RZ01-0512 / 00C0、00C1）。** 不适用于 Viper V3 HyperSpeed、Viper V4 或其他型号。

[打开 v1.17.00-r3b 帧同步实验发布](https://github.com/qimosakuyu/ViperFirmwareTools/releases/tag/v1.17.00-r3b) · [打开 v1.16.00 r4 实验发布](https://github.com/qimosakuyu/ViperFirmwareTools/releases/tag/v1.16.00-r4) · [雷蛇官方输入下载页](https://mysupport.razer.com/app/answers/detail/a_id/14169) · [RazerConfig 各选项说明](https://github.com/qimosakuyu/RazerConfig/releases/tag/v1.0.3#高级传感器逐档说明)

## v1.17.00-r3b 硬件帧同步实验版（1K / 2K / 4K + Opt-In 8K）

### 什么是硬件帧同步？解决什么痛点？

普通无线鼠标里，**传感器内部采帧时钟**（Focus Pro 35K）和 **MCU 无线发包时钟**（nRF52840 的 1K / 2K / 4K / 8K 轮询节拍）是各自独立跑的，两颗晶振之间存在几百到几千 ppm 的频差：

- **拍频抖动（Beat-Frequency / Aliasing Jitter）**：两个不同步的节拍会持续“滑移”，导致无线发包抓取到的运动数据有时刚出炉（延迟极低），有时已经陈旧了整整一帧（延迟飙升），在高速甩枪和微调时表现为周期性的微卡顿或手感飘忽。
- **与传统 Motion Sync 的区别**：传统 Motion Sync 往往依赖软件等待或额外缓冲，容易引入最高半帧到一帧的固定延迟；**硬件帧同步（Hardware Frame Sync）**直接用硬件外设捕获传感器真实出帧边沿，反过来闭环微调传感器的帧周期寄存器，让传感器“踩着无线发包的鼓点”提前刚好一截出帧，既消掉拍频抖动，又不引入额外缓冲延迟。

### 毒蝰 V3 Pro 上的硬件实现原理

`v1.17.00-r3b` 在 `v1.16.00 r4` 的 14 表无损压缩与常驻覆盖基线上，将 `2,756 B` ARM Cortex-M4 Thumb-2 帧同步引擎（`framesync_v3p.c` / `framesync_v3p.ld` / `framesync_v3p.elf`）放入 T01..T04 零填充空洞（零等待 SRAM 镜像 `0x20022xxx`），全程**零改动 `Dev1` / `Flash1` 接收器、`RADIO` 或 `TIMER0..3`**：

1. **零中断硬件捕获（GPIOTE + PPI + TIMER4）**：直接把传感器 `MOTION` 引脚的硬件边沿接到 nRF52840 的 `GPIOTE CH0 -> PPI CH8 -> TIMER4.TASKS_CAPTURE`，完全由硬件外设锁存微秒级时间戳，**零软件 GPIO 中断延迟**，彻底规避软件 ISR 抖动导致的锁相崩溃。
2. **闭环微调传感器帧周期（寄存器 `07:42`）**：在 `SWI5_EGU5` 读完 `motion_burst_poll()` 之后介入（不碰按键、滚轮打包和 16 位位移饱和路径），对比“传感器真实出帧时刻”与“无线取数目标提前量（默认 18 us）”，通过双阶段锁相环（PLL）微调 Focus Pro 35K 的帧周期寄存器 `07:42`（高 DPI 档 `D=1` 步进 `1.25 us`；`<=4000 DPI` 档 `D=2` 步进 `2.50 us`）。
3. **全回报率整数分频与 Opt-In 8K 策略**：
   - **1K（1000 us）**：自动锁相 `4k FPS`（每无线周期 4 帧，整数分频无分数拍频）；
   - **2K（500 us）**：自动锁相 `8k FPS`（每无线周期 4 帧）；
   - **4K（250 us）**：自动锁相 `20k FPS`（每无线周期 5 帧）；
   - **8K（125 us，Opt-In 显式开启）**：自动锁相 `16k FPS`（`62.5 us`/帧，每无线周期 2 帧）。因为 8K 模式下 `TIMER0` 以 `500 us` 宏槽连续发 4 包射频，引擎只在宽裕的 **Sub-slot 0 和 Sub-slot 2** 执行约 `24 us` 的 SPI 写周期操作，**Sub-slot 1 和 Sub-slot 3 零 SPI 写入**，完全避开射频紧耦合窗口。
4. **低 DPI（`<=4000 DPI`）`D=2` 量化自激防护（r3b 修复）**：自动读取当前传感器模式表 `0x2000020A`，识别 `<=4000 DPI` 下的 `D=2` 分频（单步 `2.50 us`，4K 下 5 帧跳变 `12.50 us`），自动放宽并联动 `lock_win / trk_win / ojump_thr`，彻底消除低 DPI 档位量化自激掉锁。
5. **丢边保持与静置冻结**：急停或无运动边沿时保持相位积分器不清零，连续静止 20 ms 进入静置保持，停止无意义抖动写 SPI；唤醒或切档时自动重装硬件捕获与标称周期。

### 绿色安全设计与诚实边界

- **上电默认关闭（绿色无感）**：刷完固件后冷启动默认关闭帧同步，行为与 `v1.16.00 r4` 100% 一致；全程**零运行时 Flash / UICR 写入**，不修改原厂传感器模式表。
- **随时关闭并恢复原厂寄存器**：发送关闭指令立即停用并按当前 DPI 模式自动恢复原厂 `07:42` 寄存器（`0x14` / `0x25` / `0x28`），重复关闭零 SPI 写入。
- **诚实边界说明**：
  - 当前实现为**鼠标端传感器-到-无线节拍硬件帧同步**，保留接收器 `Dev1` / `Flash1` 原厂载荷零改动（不包含接收器 LPC5528 USB SOF 端到端锁相）。
  - 已通过 **24/24 项 Unicorn ARM Cortex-M4 机器码闭环与红队对抗仿真**（含 `±3000 ppm x 4` 初始相位共 32 角点全部 100.0% 锁定、FPS 急停微调、50% 丢边保持、连续两次 `+45 us` 中断扰动 0 拍恢复、硬件 PPI vs 软件 ISR 抖动边界对比），**尚未完成真实鼠标硬件刷写实测**。

### `0B:86` 实时控制与遥测指令

- **开启 1K / 2K / 4K 自动帧同步（8K 默认旁路）**：`0B:86 op=0x10 flags=0x05`（目标提前量默认 `18 us`，支持自定义 `p_span`）
- **显式开启 Opt-In 8K + 全回报率自动帧同步**：`0B:86 op=0x10 flags=0x45`
- **立即关闭并恢复原厂 `07:42` 周期寄存器**：`0B:86 op=0x10 flags=0x00`
- **读取实时锁相遥测 / 重置统计计数**：`0B:86 op=0x11`（返回锁定标志、当前 `P` 值、相位误差等）/ `0B:86 op=0x12`

### v1.17.00-r3b 本地离线生成与校验指纹

仅需 Python 3.8+ 标准库（有 `arm-none-eabi-gcc` 时自动从 `framesync_v3p.c` 重编译，无 GCC 时自动使用随仓开源预编译的 `framesync_v3p.elf`）：

```powershell
py -3 -B .\build_v11700_framesync.py --official .\ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe
py -3 -B .\build_rollback_v11400.py --official .\ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe
```

| 内容 | 字节 | SHA-256 |
|---|---:|---|
| 离线合成 `v1.17.00-r3b` 帧同步更新器 | 5,490,347 | `7088637a83c33cc0858114685a58fb8c6d350caea31b4ce47f9a6af4b41713f2` |
| 内部 `Dev2` 鼠标固件载荷（`v1.17.00-r3b`） | 105,700 | `89b27703b92d473fef15b25309dc6ebe26f4d19873ea785f8549711d3630f5c4` |
| 离线合成 `v1.14.00` 纯原厂载荷回退更新器 | 5,494,490 | `00f093862c52cf16ae65b6db29328baee78d7b1f1e880c7e90a80678b58fdabb` |

## v1.16.00 r4 毒蝰 V3 Pro 专属功能与取舍

| 功能 | 有什么用 | 注意什么 |
|---|---|---|
| 14 张传感器模式表压缩 | 保留仿真中观察到的原表操作序列，腾出 10,922 B Flash | 不代表采样延迟或续航变好。离线对照 1,920 次操作零差异。 |
| 切档和唤醒后的设置重放 | 在已挂钩的重新初始化路径尝试恢复已登记设置；表满明确报失败 | 依赖运行时内存，可能被后续模式覆盖；不要理解为断电永久保存或所有档位都保证保持。 |
| 20K、CPI 降档和 Motion Sync | 分开比较采样配方、慢移表现及回报节奏 | 高帧可能更耗电；20K 不是 USB 回报率，Motion Sync 也不是三端锁相。 |
| 落地平滑、静止死区与高 DPI 平滑 | 在读回支持时分别比较落垫响应、微动门槛与高 DPI 滤波 | 滤波越轻更可能暴露抖动；不要把档位标签当作实测延迟。 |
| 保留接收器原厂载荷 | 变更集中在鼠标 Dev2；Dev1 / Flash1 与官方输入载荷一致 | 不升级或改写无线协议，不增加接收器帧同步。连接、低电和灯效能力由原设备决定。 |

**以上表格对应 `v1.16.00 r4` 实验补丁（不含帧同步）；如需硬件帧同步请使用上方的 `v1.17.00-r3b`。** 两者均尚未完成真机刷写、唤醒与降级回滚验收。此前 v1.15.09 的 GUI 与固定补丁保留在[旧版发布](https://github.com/qimosakuyu/ViperFirmwareTools/releases/tag/v1.15.09)，不要用旧 GUI 合成 r4 或 r3b。遇到刷写失败不要连续重试。

> 炼狱蝰蛇 V3 有线版已移至[独立仓库](https://github.com/qimosakuyu/DeathAdderV3WiredFirmwareTools)。

## v1.16.00 r4 下载与离线生成

从上方雷蛇官方支持页下载 `ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe`，然后下载对应 Release 的补丁 ZIP 与 `apply_viper_patch.py`。把三者放同一目录，执行：

```powershell
py -3 -B .\apply_viper_patch.py ".\ViperV3Pro-00C0-00C1-v1.16.00-r4-patches.zip" ".\ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe" livehook .
```

如需离线合成回退候选，把 `livehook` 替换为 `rollback`。脚本只校验输入、生成并核对一个新文件，**不会启动升级器、刷机或覆盖已有文件**。回退候选的原厂载荷离线核对一致，不保证设备接受降级。

| 内容 | 字节 | SHA-256 |
|---|---:|---|
| 官方输入 | 5,506,504 | `80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332` |
| 机型专用补丁 ZIP | 229,718 | `308c3d37fbdf08e90581685ea1b6d13f3ab6a3f5c5f0df8625d8ee880e1cafce` |
| 离线合成的 Livehook 更新器 | 5,487,625 | `659d36f95b1985a94fcfac76cb70e760832a3199bbc3d4ecb3cb62f2faa507c0` |
| 离线合成的回退候选 | 5,494,490 | `42b1573523c1417bbdf0cdf217d25acec16acc8cfb6419fc589ad497a92f2f23` |

## 源码与复现

`build_v11700_framesync.py` + `framesync_v3p.c` 构建 `v1.17.00-r3b` 硬件帧同步版，`build_rollback_v11400.py` 构建对应的原厂 `v1.14.00` 载荷回退包；`build_v11600.py` 构建 r4，`build_v3p_rollback_r3.py` 构建对应的旧版原厂载荷回退候选，`build_v11509.py` 保留作为旧版及共同解析依赖。

已确认 **73 项 r4 离线检查 + 24 项 r3b Unicorn 机器码闭环与对抗检查全部通过**，包括 14 张表、1,920 次操作零差异。这个仓库只发布自有工具、开源源码和差分补丁，不分发厂商固件或合成更新器。

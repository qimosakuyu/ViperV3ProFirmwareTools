# ViperFirmwareTools · 双模式离线差分补丁器与纯 Python 固件构造器

## 当前实验补丁 / Experimental releases

- [毒蝰 V3 Pro v1.16.00 r4（00C0/00C1）](https://github.com/qimosakuyu/ViperFirmwareTools/releases/tag/v1.16.00-r4)
- [炼狱蝰蛇 V3 有线 v1.03.00 r4（00B2）](https://github.com/qimosakuyu/ViperFirmwareTools/releases/tag/dav3-v1.03.00-r4)
- [RazerConfig v1.0.3 与传感器功能指南](https://github.com/qimosakuyu/RazerConfig/releases/tag/v1.0.3#传感器与高级功能指南)

这两份 r4 仅发布补丁和离线合成脚本，不上传厂商或合成的升级器。只通过离线验证，真机刷写及回滚未验收；请勿跨机型使用。下文的 v1.15.09 GUI 与其内置补丁仍单独使用，不适用于 r4。

> **未实机测试免责声明 / Untested on Real Hardware Disclaimer (v1.16.00 & DeathAdder V3 v1.03.00)**
>
> 新增的纯 Python 构造脚本（Viper V3 Pro `v1.16.00_compress_persist` / `StockRollback v1.14.00_r3` 与 DeathAdder V3 有线版 `00B2` `v1.03.00_livehook` / `StockRollback v1.02.00_r1`）已完成 Capstone 静态反汇编、离线 Thumb-2 仿真与独立 L3 红队审计（`53 PASS / 1,920 条独立仿真零差异` + `190 PASS`），但**尚未在真实鼠标硬件上完成上机实测**。所有重封装回滚包**载荷已逐字节核对与原厂一致，但无官方数字签名且真机回退/断电恢复尚未验证**。刷机务必有线直连、全程不断电并准备独立恢复方案；刷写固件风险自担。
>
> The new pure-Python firmware builders (Viper V3 Pro `v1.16.00_compress_persist` / `StockRollback v1.14.00_r3` and DeathAdder V3 Wired `00B2` `v1.03.00_livehook` / `StockRollback v1.02.00_r1`) passed Capstone disassembly verification, offline Thumb-2 simulation, and independent L3 binary/ABI audit (`49 PASS` + `141 PASS`, 0 P0 / 0 P1), but have **NOT yet been tested on physical hardware**. Always flash over wired USB, keep power uninterrupted, and keep the stock rollback updater ready; flash at your own risk.

面向 Razer Viper V3 Pro（及新增 DeathAdder V3 有线版 `00B2`）的轻量、开源、离线差分补丁与纯 Python 固件构造工具。

本仓库和发布包**不包含任何雷蛇原厂二进制文件或固件镜像**。用户需自行准备官方原版 `ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe`，由本工具在本地校验哈希后生成目标刷机包。

## 支持的两种生成模式

在界面顶部「目标 / Target」下拉框中选择：

1. **自定义固件 v1.15.09 (livehook)**
   - 补丁文件：`Viper.patch`（171,855 B）
   - 生成文件：`ViperV3Pro_v1.15.09_livehook.exe`
   - 修复了 v1.15.08 中 0B:86 忙状态被外层分发器改写的问题（改为 `status=0x03` + `out[0]=0xBB`）。
2. **恢复原厂固件 v1.14.00 (Stock Rollback)**
   - 补丁文件：`ViperRollback.patch`（66,176 B）
   - 生成文件：`ViperV3Pro_StockRollback_v1.14.00_r2.exe`
   - 内部三段固件镜像（Dev1 / Dev2 / Flash1）与官方原版 `v1.14.00_r2` 逐字节完全一致，仅将更新器版本比对字段调高以允许从 1.15.xx 回滚原厂。

## 使用方法 / Quick Start

1. 前往 [Releases 最新版本](https://github.com/qimosakuyu/ViperFirmwareTools/releases/latest) 下载 `ViperFirmwareTools-v1.15.09-win64.zip` 并解压（确保 `ViperPatcher.exe`、`Viper.patch`、`ViperRollback.patch` 位于同一目录）。
2. 双击运行 `ViperPatcher.exe`，在「目标 / Target」中选择要生成的版本。
3. 点击「选择文件并生成」或直接把官方原版 `v1.14.00_r2` 拖入窗口。
4. 工具会在后台线程校验原包 SHA-256、应用差分补丁、写入临时文件、回读再次校验 SHA-256，全部通过后才无覆盖发布到原文件所在目录。
5. 可通过命令行参数指定界面语言或运行离线自检：`--zh`、`--en`、`--selftest`。

## 固定校验指纹 (SHA-256)

| 文件 | SHA-256 |
|---|---|
| 官方原版输入 (`v1.14.00_r2`) | `80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332` |
| `Viper.patch` (`v1.15.09`) | `ead70157aae99082c09276ad8451dbcadfcb27b1ec75c4c0e9ccb23fc562b093` |
| 目标输出 (`v1.15.09 livehook`) | `cb0f8ebd30981a822ded8728fe8f644e728a98adcfec21c970f139c4e3ed581c` |
| `ViperRollback.patch` | `c46e6c913ef74f6d4ed2856b950c8b181b9b3ce8cd9647dc8e5f60c66f1d4446` |
| 目标输出 (`StockRollback v1.14.00`) | `4f98c826eb38b07d3a2c99cf2b90fc3f096e09758af47585e6a6c4ecead2d935` |

## 从源码编译与验证 / Build and Verify

需要 Windows PowerShell 与 **x64 TinyCC** 或 **MinGW-w64 GCC**：

```powershell
.\build.ps1
.\build.ps1 -Compiler 'C:\Tools\TinyCC\tcc.exe'
.\build.ps1 -Compiler gcc
```

`build.ps1` 会先编译并运行 `check.c` 引擎单测（含双模式头校验与交叉模式拒绝），再编译 `ViperPatcher.exe` 并核验 AMD64 架构，最后运行中英文 `--selftest`。

可使用 `verify.ps1` 对本地基准文件执行双模式端到端还原和 `fc /b` 逐字节核对：

```powershell
.\verify.ps1 -Source <v1.14.00_r2.exe> -LivehookTarget <v1.15.09.exe> -RollbackTarget <StockRollback.exe> -BuildDir <build\tcc-xxxxxxxx> -Scratch <temp-dir>
```

## 新增纯 Python 固件构造器（零原厂二进制，本地生成）

以下脚本均仅使用 Python 3.8+ 标准库，在本地校验官方原版更新器 SHA-256 后生成目标刷机包（**本仓库绝不含任何雷蛇原厂二进制或固件 EXE**）：

1. **Viper V3 Pro (`00C0/00C1`) `v1.16.00_compress_persist`**（`build_v11600.py`）
   - 14 张传感器模式表无损压缩（`0x17788..0x1B3AA`：`15,394 B -> 4,468 B`，回收 `10,926 B` Flash，独立原版二进制仿真 `1,920 == 1,920` 条操作零差异）；
   - `0x2003FF00` 双魔数常驻覆盖表 + **按位掩码 RMW 重放**（`05:44` `0x40`、`0D:48` `0x01`、`06:6B` `0x3F`、`0D:4F` `0x83`、`00:40` `0x80`，跨表切换不覆盖非目标位）+ 挂钩 `0x1B4DA` 与 `0x2621A`（`0x16B6C` 独立重初始化路径）；`Dev1/Flash1` 接收器零改动。
   - 输入官方原版 `ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe`（`80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332`）-> 期望输出 `ViperV3Pro_v1.16.00_compress_persist.exe`（`5,487,625 B`，SHA-256 `659d36f95b1985a94fcfac76cb70e760832a3199bbc3d4ecb3cb62f2faa507c0`）。
2. **Viper V3 Pro 原厂回滚包 `StockRollback_v1.14.00_r3`**（`build_v3p_rollback_r3.py`）
   - `DevFWVer2 = 1.99.00`，`Dev1/Dev2/Flash1` 载荷已逐字节核对与官方 `v1.14.00` 一致（去官方签名、真机回退未验证）。
   - 期望输出 `ViperV3Pro_StockRollback_v1.14.00_r3.exe`（`5,494,490 B`，SHA-256 `42b1573523c1417bbdf0cdf217d25acec16acc8cfb6419fc589ad497a92f2f23`）。
3. **DeathAdder V3 有线版 (`00B2`) `v1.03.00_livehook`**（`build_dav3_v10300.py`）
   - 20,000 FPS 三联解锁（`06:6D 8F->98`、`06:53 03->02` x2、`06:6E=0x80`）、`05:44=0x45` 核验、Motion Sync 默认关闭；
   - `0B:86` 实时接口带 `PRIMASK` 现场保存/还原与全路径 SPI 布尔返回值核验（选页/写入/读出/恢复任一失败即返回 HID `status=0x03` 且绝不写入持久表，合法 `0xFF` 读值与 SPI 失败严格区分）+ `0x04005F00` 双魔数持久覆盖表。
   - 输入官方原版 `DeathAdderV3_00B2_FirmwareUpdater_v1.02.00_r1.exe` -> 期望输出 `DeathAdderV3_00B2_v1.03.00_livehook.exe`（`14,030,689 B`，SHA-256 `42654b6ff0c62bd8df5292149dce7821f76c1fbd00a703c5589289a75f6c2315`）。
4. **DeathAdder V3 有线版 (`00B2`) 原厂回滚包 `StockRollback_v1.02.00_r1`**（`build_dav3_rollback.py`）
   - `DevFWVer = 1.09.00`，`DevFWLine` 载荷已逐字节核对与官方 `v1.02.00` 一致（去官方签名、真机回退未验证）。
   - 期望输出 `DeathAdderV3_00B2_StockRollback_v1.02.00_r1.exe`（`14,030,316 B`，SHA-256 `622fc3bc4c77630735fe3f4ab7b4077c156552423429264bf1a69c78582cc2ca`）。

## 关联仓库 / Related Repository

- **[RazerConfig](https://github.com/qimosakuyu/RazerConfig)**：全系雷蛇鼠标通用轻量离线 Win32 x64 配置驱动（83+ 实机 PID + 未知 PID 自动探测，原厂固件开箱即用，搭配上述 livehook 固件自动解锁实时传感器寄存器控制项）。
- **[ViperConfig](https://github.com/qimosakuyu/ViperConfig)**：早期 Viper V3 Pro 专用版归档仓库。

## 边界说明与许可

- MIT 许可证仅覆盖本仓库中的工具源码与脚本，不涵盖任何第三方固件数据的分发授权。
- 输出完整路径上限为 242 个 UTF-16 字符；如遇同名输出文件直接中止，绝不覆盖。
- 原厂回滚包仅用于设备可正常枚举和通信时的版本回滚，不能承诺修复硬件损坏或无法进入引导模式的设备。
- 本项目为独立社区工具，与 Razer 无任何隶属或背书关系。刷写固件存在风险，请务必有线直连鼠标并自担风险。

## 高级传感器逐档说明

以下按 **RazerConfig v1.0.3** 的界面顺序。档位名和数值来自界面；「原厂」是预设标签，不表示每只鼠标的出厂值都相同。「可能」是需要实际对比的取舍，不是实测成绩。高级页同时包含**原厂协议项**和 **Livehook 项**：后者不刷兼容固件一般不可用；前者同样要设备能读回，不支持则灰显。未知机型默认只读。

### 1. 传感器帧率（Livehook）

传感器拍帧和电脑收报告是两件事。20,000 FPS 档不等于 20,000 Hz 的 USB 回报率。

| 界面选项 | 有什么用 | 有什么代价或限制 |
|---|---|---|
| 20,000 FPS | 选择高采样预设，用来比较快速移动与起手表现 | 不代表实测恒定 20K；无线可能更耗电，也不保证比原厂更低延迟。 |
| 13,000 FPS 候选 | 提供较低固定帧率方向的对照预设 | 名称里的 13K 是候选值，不是仪器测量。 |
| 动态 | 让固件按内部策略选择采样强度 | 状态切换时表现可能变化，做固定帧率对照时不容易归因。 |
| 出厂高帧 | 用高帧方向的既有配方做对照 | 不是把整只鼠标恢复出厂；不同模式原值可能不一样。 |
| 固件高帧 | 选择固件模式表中的另一套高帧配方 | 与 20K 档或出厂高帧不是同一预设，不保证排序或实际档速。 |
| 固件高 CPI | 选择固件为高 CPI 路径使用的配方 | 不会提高最高 DPI；不一定更适合低 DPI。 |
| 固件模式 2 | 保留固件表中的另一组原生组合，方便对照 | 没有一手数据能证明它的频率或延迟优势，别把编号当等级。 |
| 固件低功耗 | 比较偏省电的模式组合 | 采样或唤醒表现可能改变；续航提升没有测定。 |
| 自定义配置 | 显示读到了未收录组合 | 是状态提示，不是可写入的第 9 档。 |

### 2. 动作同步 / Motion Sync（Livehook）
- **关**：作为不使用同步滤波的对照，追求未经该设置处理的响应；报告间速度波动可能更明显。
- **开**：让采样和报告节奏按设备支持方式配合，看看曲线是否更均匀；响应和手感可能变化，不保证增加固定的延迟，也不是无线、USB 和传感器的三端帧锁。

### 3. CPI 降档（Livehook）
- **默认**：保留该预设的降档行为，适合当基线；不同速度或模式下的表现需要实测。
- **关闭**：避免这条降档策略介入，用来比较低速微瞄；细微噪声可能更明显。不改变你设定的 DPI 或设备上限。

### 4. 落地平滑（Livehook）
- **6.25 ms 极短**：用较短的落地滤波预设，方便频繁抬鼠后迅速重定位；落垫重或表面粗时可能更容易看到跳动。
- **12.5 ms 适中**：介于极短与保守档，适合先比较跟手与落地稳定；仍可能感觉到一点过渡。
- **450 ms 原厂**：选界面标作原厂的保守配方；落垫过渡可能更明显。不要把标签当成已经测到的半秒输入延迟。
- **固件高 CPI**：使用另一组高 CPI 配方；不同垫面或 DPI 不一定同样舒服。
- **模式原值 / 自动**：显示未收录的当前配方，或保留原样；它不是一个可写入的统一“自动”开关。上述毫秒数均为界面标签。

### 5. 动态灵敏度、灵敏度曲线和起效阈值（原厂协议）
- **动态灵敏度关 / 开**：关能作为固定灵敏度的基线；开能兼顾慢速微调与快速转向，代价是同样移动距离可能因手速不同而得到不同输出。
- **经典**：从较传统的加速手感开始试，适合逐步熟悉；快甩时容易超过原本习惯的转向量。
- **自然**：用于比较更柔和的变化；如果想要很明确的快速转向变化，可能觉得不够强。
- **跳跃**：适合比较阈值附近更明显的倍率变化；速度刚好在边缘时可能手感跳变。
- **自定义**：支持时用五个控制点调预览，按「重置曲线」回到平直曲线，不是恢复整只鼠标出厂值。控制更细，但陡峭曲线会让微调难复现。
- **起效阈值**：控制当前曲线何时介入。过低，慢速微瞄也可能触发；过高，快速转向才有机会触发。预览不是各机型的速度标定。

### 6. 传感器角度档位（原厂协议）
支持时可在 **−44° 到 +44°** 内旋转追踪坐标轴；**0°** 是不加旋转的对照。斜握时可用小角度补偿；换握姿或借给别人时可能整体跑偏。它不会自动把曲线拉直。

### 7. 无线休眠（原厂协议）
设置静置多久进入无线休眠。**短一些**有利于闲置省电，但可能更常遇到唤醒；**长一些**减少反复睡醒，但闲置耗电可能增加。**0 秒**按机型实际行为核对，不把它解释成通用的永久不休眠。有线版不适用。

### 8. 低电量阈值（原厂协议）
本工具接受 **5%–100%**。设高一点能更早提醒充电，也可能提前出现告警；设低一点平时干扰少，但留的充电时间较短。它不是电池容量设置。

### 9. 静止死区（Livehook）
- **全关（Raw）**：更容易看到极轻的位移，适合做微动对照；桌面震动和静态抖动也更容易显出来。
- **轻度（原厂）**：偏向平衡微动与防抖；细小起手仍可能被过滤一点。
- **强防震**：倾向压住静止时的细碎抖动；特别小的主动微调也可能被吞掉。

### 10. 直线修正（Livehook）
- **关**：尽量保留原始轨迹，适合作为竞技瞄准基线；人手抖动不会靠这项遮盖。
- **开**：接近直线的移动可能更容易拉直；斜向微调或画弧时可能失真。不是“传感器角度”。

### 11. 禁止传感器休眠（Livehook）
- **关**：允许内部使用省电状态；静置后第一次移动可能受唤醒过程影响。
- **开**：在支持路径上抑制传感器睡眠，用来对比重复起手；无线耗电可能增加，也不代表无线链路永远在线或唤醒必然零延迟。

### 12. 接收器灯效（原厂协议）
- **模式 0**：保留设备定义的基础模式；不能保证所有接收器都表示关灯。
- **连接状态**：适合快速判断是否已连接；灯色不是信号强度读数。
- **电量指示**：方便不打开软件看电量等级；颜色、常亮与否取决于接收器。
- **低电警示**：更关注电量是否跌到警戒线；不适合随时读剩余比例。有线鼠标不提供接收器灯效。

### 13. 高 DPI 平滑（Livehook）
- **全关（Raw）**：用来对比关闭这一层平滑后的细节；高 DPI 下手抖和底噪更容易显现，不等于整个数据链零滤波。
- **轻度（原厂）**：只做轻度平滑方向的基线；微小快速变化可能没那么明显。
- **中度**：在高 DPI 下进一步压住细碎波动；瞬态手感可能比轻度柔一些。
- **重度**：适合主要在意线条稳定的对比；更可能牺牲手感的直接性，留意急停和微调。

**两套 r4 固件的额外边界：** Livehook 让兼容软件能实时调整已识别的项目，免去每改一项就刷一次；这不等于原厂固件开放了所有写入。毒蝰 r4 的模式表压缩与设置重放也不是硬件帧同步：切档、唤醒、完全断电及回滚的实际表现仍需逐项验收。刷写中途报错时不要反复试刷；先保留当前错误文字、包版本与文件摘要，再区分设备状态和打包问题。

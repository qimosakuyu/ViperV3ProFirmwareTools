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

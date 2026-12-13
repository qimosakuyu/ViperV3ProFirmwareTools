# ViperFirmwareTools · 双模式离线差分补丁器

面向 Razer Viper V3 Pro 的轻量、开源、原生 Win32 x64 差分补丁工具（零外部运行时依赖，内置中英文双语界面）。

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

## 关联仓库 / Related Repository

- **[ViperConfig](https://github.com/qimosakuyu/ViperConfig)**：配套的轻量离线 Windows x64 配置驱动工具（原厂固件开箱即用，刷入 `v1.15.09 livehook` 固件后可自动解锁实时传感器寄存器控制项）。

## 边界说明与许可

- MIT 许可证仅覆盖本仓库中的工具源码与脚本，不涵盖任何第三方固件数据的分发授权。
- 输出完整路径上限为 242 个 UTF-16 字符；如遇同名输出文件直接中止，绝不覆盖。
- 原厂回滚包仅用于设备可正常枚举和通信时的版本回滚，不能承诺修复硬件损坏或无法进入引导模式的设备。
- 本项目为独立社区工具，与 Razer 无任何隶属或背书关系。刷写固件存在风险，请务必有线直连鼠标并自担风险。

# Viper V3 Pro Firmware Tools

> [!WARNING]
> **使用前必读 · 非官方 · 本批仅离线验证**　实验性固件研究工具，不是官方更新器。错刷可能造成鼠标或接收器永久失效，回滚不保证成功。普通调参无需刷固件。
> [完整风险和责任边界 / Read before use](DISCLAIMER.md) · [许可 / License](LICENSE) · [反馈 / Issues](https://github.com/qimosakuyu/ViperV3ProFirmwareTools/issues)
> Experimental firmware tools. The mouse or receiver can become permanently unusable. Recovery is not guaranteed. Offline checks only; no hardware validation.

> **2026-12-30 · 离线校验 / Offline only** · [本批文件与验证范围](OFFLINE.md) · [SHA-256](SHA256SUMS_OFFLINE.txt) · [JSON](offline-bundle.json)
> 未做真机刷写、掉电或恢复验收。仓库不分发厂商二进制。 / No device or recovery test; no vendor binaries.


> [!CAUTION]
> **刷写安全红线 / Flashing Safety Redline**：刷写前务必关闭 Synapse 与所有鼠标驱动，并用有线直连主板 USB 接口——**严禁点击左侧「接收器 / Dongle」页签更新，仅允许点击右侧「鼠标 / Mouse」页签更新**（本仓库仅修改鼠标本体固件，误刷接收器极易导致无线接收器变砖）。进度到达 100% 后直接关闭更新器即可。

> **高风险实验性固件工具 · 独立非官方项目 / High-Risk Experimental Firmware Tool · Unofficial Independent Project**
>
> 本项目为独立社区开源研究工具，**与 Razer Inc.（雷蛇）及任何硬件厂商无任何隶属、授权或背书关系**。本仓库**不分发**任何厂商专有固件或合成更新器，仅提供原创开源源码、构建脚本与差分工具；部分实验版本（如 `v1.17.00-r3c`、`v1.16.00-r4`）**尚未完成真机刷写验收**。刷写非官方修改固件存在**设备永久变砖、失去官方保修/RMA 资格、电池或无线异常及无法降级恢复**等不可逆风险，且可能违反游戏反作弊或电竞赛事规则。**本软件按“现状”（AS IS）提供，不附带任何明示或默示担保；使用前请务必完整阅读文末[《法律与免责声明》](#法律与免责声明--legal--liability-disclaimer)，一切后果由使用者自行承担。**
>
> This is an independent, unofficial open-source research project **not affiliated with, authorized, sponsored, or endorsed by Razer Inc. or any hardware vendor**. This repository **does not distribute** proprietary vendor firmware or patched updaters—only original open-source code, build scripts, and patch tooling. Experimental builds (including `v1.17.00-r3c` and `v1.16.00-r4`) **have not completed physical hardware flashing validation**. Flashing modified firmware carries irreversible risks of **permanent bricking, voided warranty/RMA, hardware/battery/RF malfunction, and failed rollback**, and may violate game anti-cheat or tournament rules. **PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND; READ THE FULL [LEGAL & LIABILITY DISCLAIMER](#法律与免责声明--legal--liability-disclaimer) BEFORE USE. YOU ASSUME ALL RISK.**

**仅适用于毒蝰 V3 Pro（RZ01-0512 / 00C0、00C1）。** 不适用于 Viper V3 HyperSpeed、Viper V4 或其他型号。

[打开 v1.17.00-r3c 帧同步实验发布](https://github.com/qimosakuyu/ViperV3ProFirmwareTools/releases/tag/v1.17.00-r3c) · [打开 v1.16.00-r4 实验发布](https://github.com/qimosakuyu/ViperV3ProFirmwareTools/releases/tag/v1.16.00-r4) · [雷蛇官方输入下载页](https://mysupport.razer.com/app/answers/detail/a_id/14169) · [RazerConfig 各选项说明](https://github.com/qimosakuyu/RazerConfig/blob/main/README.md#高级传感器逐档说明)

## v1.17.01 · 独立有线 USB SOF 晚读实验版 / Standalone Wired SOF Late-Read (Tail-Flash)

> **独立源码边界与验证口径**：本版本基于 `v1.17.00-r3c` 拆分出 6 个独立文件（`build_v11700_tail_wired.py`、`framesync_v3p_tail.c`、`framesync_v3p_tail.ld`、`framesync_v3p_tail.elf`、`tail_flash_resources.py`、`test_v11700_tail_wired.py`），将有线 USB SOF 晚读模块放置于尾段 Flash XIP（`0x0002A000..0x0002A480`，1152 B），通过 SRAM 8B veneer 跳转，**不改动接收器（Dev1 / Flash1）**，冷启动默认关闭（有线回落原厂 `TIMER3.CC[1]=680us`、`PPI=0`），切无线时自动撤销 `PPI_CH9..11` 并恢复原厂周期。完整真机长期可靠性及降级回退验收仍处于 **HOLD** 状态，普通调参请直接使用驱动工具，无需刷写固件。

| 文件 / File | Bytes | SHA-256 | 说明 / Notes |
|---|---:|---|---|
| `build_v11700_tail_wired.py` | 17,547 | `ae25e98912a3a9fb71585deb053565d66a38ce7e8e8edffd4f5e0cd24cdedaab` | 独立离线构建脚本（默认目标 `v1.17.01`） |
| `framesync_v3p_tail.c` | 46,553 | `0c26d21b46ab993ec24b568ab221e8b81ec23fef35b14ce1baf30b1805fff8d4` | 独立 C 源码（0 BOM，含无线帧同步 + 尾段有线晚读 + RF_STATE 修复） |
| `framesync_v3p_tail.ld` | 1,350 | `ef900da27b0452e342ccfc800d564ce25641ca9df833322ab3b1f8e9243d10a7` | 尾段 Flash XIP + SRAM 槽位链接脚本 |
| `framesync_v3p_tail.elf` | 16,028 | `734b0e5bb6bfc10489a47945aa0abe1988cd7ee3a76c556eb3c439811c7f975e` | Arm GCC 14.2.1 可复现编译 ELF（开源原创源码编译，不含厂商载荷） |
| `tail_flash_resources.py` | 11,900 | `15f357be52d7a8e68af10616f430802b41a9a075209b2c74abb4a28b356792e6` | 尾段 Flash 资源与布局校验模块 |
| `test_v11700_tail_wired.py` | 10,941 | `1063080ef58c3b17d2c637aa52f1f8db05b104c0d47959e63115d38ae623ff6b` | 尾段有线晚读离线仿真测试（6/6 PASS） |

- **离线双轨回归**：`python test_v11700_tail_wired.py`（6/6 PASS）与 `python test_v11700_framesync.py`（43/43 PASS，0 SKIP，0 FAIL）；Arm GCC 14.2.1 原位重编 `framesync_v3p_tail.elf` 字节级可复现。
- **配合驱动**：有线晚读控制项已同步至 [ViperConfig v1.15.09-r6](https://github.com/qimosakuyu/ViperConfig/releases/tag/v1.15.09-r6)（0B:86 `op=0x13/0x14/0x15`）。

## v1.17.00-r3c · 鼠标端闭环帧同步实验版 / Experimental Mouse-Side Frame Sync

> **重要原理边界（不误导）**：本工具**只修改鼠标端固件（Dev2），完全不改动接收器（Dongle / Dev1）固件**。它不是“接收器发硬触发信号”的双端硬件帧同步，而是**鼠标端单端硬件闭环锁相**——利用鼠标主控 nRF52840 的 `GPIOTE + PPI + TIMER4` 记录传感器运动边沿，以接收器已建立的 2.4G 无线读取**开始时刻**作参考，微调传感器 `07:42` 帧周期。默认目标是提前 18 µs，**不是实测延迟或性能提升**。实际提前量、运行功耗和无线稳定性仍需硬件测量；接收器端 100% 保持原厂固件不变。

- **冷启动关闭。** 通过 [RazerConfig 的帧同步页](https://github.com/qimosakuyu/RazerConfig/releases/latest)主动开启。常规模式覆盖 1K、2K、4K；8K 另外勾选。8K 无线运行时，仅在每个 500 µs 宏槽的第 0、2 子槽评估同步，写入另受安全窗口限制。
- **按传感器模式选择步进。** 分开处理 D=1 和 D=2，避免在低 DPI 档位套用另一种步进。丢边达到阈值后冻结积分，连续收到 4 个有效边沿后退出保持。
- **切有线或 RF 停用时退出跟踪。** 请求关闭后恢复当前模式的原厂周期；遇到总线忙或不安全窗口会延后。遥测 bit 7 表示仍待恢复，不能当成关闭完成。连续 3 次 SPI 故障会锁存；若 DMA 停止未确认，隔离可能持续，运动读取也可能中断。
- 帧同步参数不写入运行时 Flash。此设计不等于刷写无风险。回滚文件能离线构建，不代表实体设备一定可以降级。
- 接口 0B:86：0x10 配置、0x11 读取遥测、0x12 清统计。清统计不等于清除故障锁存。修改帧率预设前先确认帧同步关闭且不处于待恢复或故障状态。

### 离线验证与构建

[中文构建说明、内存布局与逐版本 SHA-256](README_ZH.md) · [上一版 r3b](https://github.com/qimosakuyu/ViperV3ProFirmwareTools/releases/tag/v1.17.00-r3b)

自备原版 v1.14.00_r2 输入，不要运行生成的更新器。支持 Arm GCC 12.2.1 和 14.2.1，分别固定完整 ELF。当前默认与 GCC 14 产物已统一为同一校验值。无 ARM GCC 时可校验预编译文件，但第 41 项本地重编验证会被标为跳过。仓库根目录的 release-checksums.json、旧版差分工具和 GUI 属于以前版本，不是 r3c 的构建入口。

**English:** Frame Sync is experimental, off at boot and separately opt-in at 8K. It targets an 18 µs lead relative to the start of a wireless read; this is not a measured latency reduction. The default and GCC 14 ELFs currently share the same verified hash. Use a fresh copy per toolchain, Python 3.12, Unicorn 2.1.4 and your own original v1.14.00_r2 updater named official.exe. Follow the commands in [the build guide](README_ZH.md). The strict local test requires Arm GCC 12.2.1 or 14.2.1. No physical flashing, rollback, RF or battery validation was performed. Do not run the generated updaters.

## v1.16.00-r4 毒蝰 V3 Pro 专属功能与取舍

| 功能 | 有什么用 | 注意什么 |
|---|---|---|
| 14 张传感器模式表压缩 | 保留仿真中观察到的原表操作序列，腾出 10,922 B Flash | 不代表采样延迟或续航变好。离线对照 1,920 次操作零差异。 |
| 切档和唤醒后的设置重放 | 在已挂钩的重新初始化路径尝试恢复已登记设置；表满明确报失败 | 依赖运行时内存，可能被后续模式覆盖；不要理解为断电永久保存或所有档位都保证保持。 |
| 20K、CPI 降档和 Motion Sync | 分开比较采样配方、慢移表现及回报节奏 | 高帧可能更耗电；20K 不是 USB 回报率，Motion Sync 也不是三端锁相。 |
| 落地平滑、静止死区与高 DPI 平滑 | 在读回支持时分别比较落垫响应、微动门槛与高 DPI 滤波 | 滤波越轻更可能暴露抖动；不要把档位标签当作实测延迟。 |
| 保留接收器原厂载荷 | 变更集中在鼠标 Dev2；Dev1 / Flash1 与官方输入载荷一致 | 不升级或改写无线协议，不增加接收器帧同步。连接、低电和灯效能力由原设备决定。 |

**以上表格对应 `v1.16.00-r4` 实验补丁（不含帧同步）；如需硬件帧同步请使用上方的 `v1.17.00-r3c`。** 两者均尚未完成真机刷写、唤醒与降级回滚验收。此前 v1.15.09 的 GUI 与固定补丁保留在[旧版发布](https://github.com/qimosakuyu/ViperV3ProFirmwareTools/releases/tag/v1.15.09)，不要用旧 GUI 合成 r4 或 r3c。遇到刷写失败不要连续重试。

> 炼狱蝰蛇 V3 有线版已移至[独立仓库](https://github.com/qimosakuyu/DeathAdderV3WiredFirmwareTools)。

## v1.16.00-r4 下载与离线生成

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

`build_v11700_framesync.py` + `framesync_v3p.c` 构建 `v1.17.00-r3c` 硬件帧同步版，`build_rollback_v11400.py` 构建对应的原厂 `v1.14.00` 载荷回退包；`build_v11600.py` 构建 r4，`build_v3p_rollback_r3.py` 构建对应的旧版原厂载荷回退候选，`build_v11509.py` 保留作为旧版及共同解析依赖。

本仓库不分发厂商输入或合成更新器。预发布版适用于离线研究，不是经过实机验收的稳定固件。

## 法律与免责声明 / Legal & Liability Disclaimer

### 1. 非官方声明与商标归属 / Non-Affiliation & Trademarks
本项目（`ViperV3ProFirmwareTools`）为独立个人/社区开源技术研究项目，**与 Razer Inc.（雷蛇）、PixArt Imaging、Nordic Semiconductor、NXP Semiconductors 或任何其他硬件/软件厂商均无任何隶属、合作、授权、赞助或背书关系**。文中提及的 `Razer`、`Viper`、`Focus Pro`、`HyperPolling`、`Motion Sync`、`DeathAdder`、`nRF52840`、`LPC5528` 及其他产品名称、型号与标识均为其各自权利人的注册商标或商标，仅用于客观说明硬件兼容性与研究对象。

`ViperV3ProFirmwareTools` is an independent open-source research project and is **not affiliated with, associated with, authorized, endorsed, or sponsored by Razer Inc., PixArt Imaging, Nordic Semiconductor, NXP Semiconductors, or any other vendor**. All product names, model numbers, and trademarks mentioned herein are the property of their respective owners and are used strictly for descriptive hardware-identification purposes.

### 2. 零厂商专有文件分发与研究范围 / Zero Proprietary Redistribution & Clean-Room Scope
本仓库**不托管、不包含、亦不分发**任何厂商专有固件、官方更新器可执行文件或已合成的修改固件镜像。随仓提供的 `framesync_v3p.elf` 仅由本仓库开源源码（`framesync_v3p.c`、`framesync_v3p.ld`）编译生成，不包含任何第三方专有代码。使用者须自行从厂商官方支持渠道合法获取原始更新器并遵守厂商自身许可条款；本项目仅供个人合法拥有设备的底层互操作性、硬件行为研究与学习之用。**使用者不得对外分发、出售或商业化利用本地合成的含厂商专有载荷的二进制文件**，否则由此引发的一切知识产权或合规责任由使用者自行承担。

This repository **does not host, include, or redistribute** any proprietary vendor firmware, official updater executables, or pre-patched updater binaries. The included `framesync_v3p.elf` is compiled exclusively from this repository's own original source files (`framesync_v3p.c`, `framesync_v3p.ld`) and contains zero vendor code. Users must independently obtain the official updater from Razer's official support channels subject to Razer's terms. This project is provided solely for personal hardware interoperability, educational research, and analysis on devices lawfully owned by the user. **Users must not redistribute, publish, or commercially exploit locally synthesized binaries containing proprietary vendor payloads**, and bear sole responsibility for complying with applicable laws and vendor EULAs.

### 3. 风险自担（变砖、保修、硬件与数据） / Full Assumption of Risk
修改或刷写外设固件属于高风险底层操作。使用者在下载、构建、运行或刷写任何由本项目生成的文件前，即视为充分知晓并**自行承担全部风险**，包括但不限于：
- 鼠标或无线接收器永久损坏（“变砖”）、无法开机、无法配对或无法被系统识别；
- 厂商官方质保失效、RMA 售后被拒或产生维修/更换费用；
- 高帧率、8K 无线或帧同步模式导致的异常功耗、电池寿命衰减、发热、丢帧、断连或无线射频不稳定；
- 设备板载配置丢失、系统异常，或回退包无法降级/无法恢复原厂状态。

Modifying or flashing peripheral firmware is an inherently high-risk operation. By building, running, or flashing anything produced with this repository, **you expressly assume all risks**, including without limitation: permanent bricking of the mouse or receiver; voided manufacturer warranty or denied RMA; abnormal power consumption, battery degradation, thermal/RF/wireless instability, or hardware damage; profile/data loss; and the inability of rollback packages to downgrade or recover a malfunctioning device.

### 4. 电竞赛事与反作弊合规责任 / Esports, Anti-Cheat & Tournament Compliance
本项目不保证任何修改固件、传感器寄存器调整或硬件帧同步功能符合任何游戏服务条款、反作弊系统规则（包括内核级反作弊）或线上/线下电竞赛事硬件规范。使用者在参与任何多人联机或竞技比赛前，须自行核实并承担全部合规及账号/参赛资格风险。

No representation is made that modified firmware, sensor register adjustments, or hardware frame sync comply with any game Terms of Service, anti-cheat system, or tournament/LAN hardware rules. Users are solely responsible for verifying compliance and assume all risks of account penalties or disqualification.

### 5. 无担保与责任限制（非商用与实质二次开发许可） / No Warranty & Limitation of Liability (Non-Commercial License)
本项目依据仓库根目录下的 [非商用与实质二次开发许可协议](LICENSE) 发布（可自用、可改 UI 与底层逻辑，严禁商用及原样搬运换皮）。在适用法律允许的最大范围内：
- **按“现状”提供**：本软件、源码、补丁脚本及文档均按“现状”（AS IS）提供，作者与贡献者不作任何明示或默示担保，包括但不限于适销性、特定用途适用性、稳定性、安全性或不侵权担保。
- **无赔偿责任**：在任何情况下，作者或贡献者均不对因使用或无法使用本项目（或由其生成的任何文件）所引起的任何直接、间接、附带、特殊、惩罚性或后果性损害承担责任（包括但不限于硬件损毁、数据丢失、利润或比赛资格损失），无论该等索赔基于合同、侵权（含过失）、严格责任或其他法理，即便事先已被告知可能发生此类损害。
- **无维护与支持义务**：作者与贡献者不承担任何技术支持、救砖协助、硬件维修/赔偿、错误修复或适配未来官方固件/系统的义务。

This project is licensed under the [Non-Commercial Personal Use & Substantive Derivative License](LICENSE) (free for personal use, UI customization, and core logic improvements; strictly non-commercial and no verbatim reposting/reskinning). TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW:

> **THE SOFTWARE, SOURCE CODE, PATCH SCRIPTS, AND DOCUMENTATION ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, SAFETY, RELIABILITY, AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS, MAINTAINERS, OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY—WHETHER IN AN ACTION OF CONTRACT, TORT (INCLUDING NEGLIGENCE), STRICT LIABILITY, OR OTHERWISE—ARISING FROM, OUT OF, OR IN CONNECTION WITH THE SOFTWARE, ANY LOCALLY SYNTHESIZED FIRMWARE, OR THE USE OR OTHER DEALINGS IN THE SOFTWARE, INCLUDING HARDWARE BRICKING, WARRANTY LOSS, BATTERY OR COMPONENT DAMAGE, DATA LOSS, OR ACCOUNT/TOURNAMENT PENALTIES. THE AUTHORS ASSUME NO OBLIGATION TO PROVIDE SUPPORT, RECOVERY, UPDATES, OR MAINTENANCE.**

### 6. 权利人联系与中立处理 / Rights-Holder Notice & Neutral Takedown
本项目尊重所有第三方的合法知识产权。如任何权利人认为本仓库中的任何公开内容涉嫌侵犯其合法权益，请通过 GitHub Issue 或仓库维护者公开联系方式提交具体说明与权属依据，维护者将在核实后及时、中立地审查并处理（包括修改或移除相关内容）。

This project respects third-party intellectual property rights. If any rights holder believes that material in this repository infringes their rights, please contact the maintainer via GitHub Issues or public profile contact details with specific identification and supporting basis for prompt, good-faith review and removal where appropriate.

## 中英使用说明与功能详解 / Bilingual Usage & Feature Guide

- 完整功能开/关对比、专业术语说明、大白话解读及中英使用步骤，请查看：[USAGE_AND_FEATURES_ZH_EN.md](./USAGE_AND_FEATURES_ZH_EN.md)
- Full Chinese/English feature breakdown (ON vs OFF, technical + plain language) and step-by-step usage guide: [USAGE_AND_FEATURES_ZH_EN.md](./USAGE_AND_FEATURES_ZH_EN.md)

## 刷完怎么用 & 新手避坑 / Quick FAQ After Flashing

1. **怎么确认刷成功了？** 打开配套驱动（[RazerConfig](https://github.com/qimosakuyu/RazerConfig)；毒蝰 V4 Pro 用 [ViperV4ProConfig](https://github.com/qimosakuyu/ViperV4ProConfig)）点击**刷新**，原本灰色的「高级传感器」底层选项亮起并可正常读回，即表示固件钩子已生效。
2. **刷完还能开雷云（Razer Synapse）吗？** 刷机过程与用开源驱动调参时**必须完全退出雷云**，避免雷云后台抢占 HID 接口或把刚写好的寄存器覆盖回原厂值。
3. **风险底线**：离线仿真与字节校验通过**不等于真机实测通过**，请务必同时生成并保留官方回滚包，切勿拿唯一主力鼠标盲刷未经真机验证的实验固件。

## 高回报率掉速与无线干扰排查 / Polling Rate & Wireless FAQ

1. **为什么有线直连（00C0）最高只有 1000 Hz？**
   - 毒蝰 V3 Pro 的**有线模式（PID `0x00C0`）**由硬件设计限定最高 **1000 Hz**，仅无线 8K 接收器（PID `0x00C1`）支持 2000 / 4000 / 8000 Hz（注：Viper V3 Pro SE 标配 1K 接收器）。插线充电切回 1000 Hz 属于正常行为，并非 USB 掉速。
2. **使用 00C1 无线接收器遇到掉速、卡顿或锁 1K 怎么查？**
   - **先查 USB 协商速率**：打开配套驱动（RazerConfig v1.0.9+ 或新版 ViperConfig）查看固件栏，若提示 `USB 1.1 全速 (限1K)`，请改插主板背面原生 USB 口并避开前置面板/未供电集线器，同时关闭 Windows USB 选择性暂停与根集线器省电。
   - **再排 2.4 GHz 干扰与系统调度**：USB 2.0 高速只是链路前提；请用原装延长线将 00C1 接收器放到鼠标垫近处并远离活跃 USB 3.0 硬盘/接口（防止 2.4 GHz 射频干扰）。若双 8K 外设（鼠标 + 磁轴键盘）同时使用，请插到不同的主板 xHCI 根集线器。
   - **核对测速工具与 DPI**：网页测速器常受浏览器 1K–2K 上限影响，请使用原生测速工具；8000 Hz 建议搭配 **1600–3200 DPI** 保证日常滑动饱和。

<!-- LEGAL-NOTICE:START -->
## 安全红线与免责声明 / Safety Redline & Disclaimer
- **刷前四项自检**：① 核对精确型号与 USB PID（严禁跨型号混刷）；② 校验文件 SHA-256；③ 备好原厂回滚包；④ 知晓刷写可能导致保修失效或设备变砖，风险自担。
- **非官方与零原厂二进制 / Non-Affiliation & No Binaries**：独立社区研究项目，与 Razer Inc. 及 PixArt Imaging 无隶属关系，不含亦不分发任何受版权保护的原厂固件镜像；依据本仓 [LICENSE](LICENSE)（非商用许可）按原样（AS-IS）提供，反作弊与赛事合规由用户自负。
- **免费防骗 / Free & Anti-Scam**：完整源码与脚本均在 GitHub 免费获取，严禁商用与二手平台付费倒卖；作者不提供付费售后，请警惕二次打包篡改。
- **权利人通道与完整条款 / Contact & Full Terms**：权利人如有异议请通过 [GitHub Issues](https://github.com/qimosakuyu/ViperV3ProFirmwareTools/issues) 联系核实处理；完整条款见 [DISCLAIMER.md](https://github.com/qimosakuyu/qimosakuyu/blob/main/DISCLAIMER.md)。
<!-- LEGAL-NOTICE:END -->

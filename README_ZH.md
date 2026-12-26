# Viper V3 Pro v1.17.00-r3c · 硬件帧同步预发布版

非官方，供离线研究。设备固件版本仍显示 1.17.00，文件身份以 SHA-256 为准。本目录包含源码、链接脚本、两个独立工具链的 ELF 和离线测试，不含厂商升级器或合成程序。本仓许可协议仅覆盖本项目有权授权的代码，不授予厂商固件或商标权利。勿运行生成的更新器；离线验证不包含实物刷写、无线时序、功耗与降级。

## 在新目录中构建和回归

自备合法取得的原版 v1.14.00_r2 输入，复制到当前目录命名为 official.exe。使用 Python 3.12、Unicorn 2.1.4，不用 -O。构建脚本仅需 Python 标准库。Arm GNU Toolchain 12.2.Rel1 和 14.2.Rel1 分别解压，确保当前进程 PATH 首项为所选工具链 bin。每个工具链在全新目录单独执行，不共用已有输出。

    arm-none-eabi-gcc -dumpfullversion
    python -B build_v11700_framesync.py
    python -B build_rollback_v11400.py
    python -B test_v11700_framesync.py --release

运行 T1–T40 需要同目录的 official.exe 及上述两个默认文件名的输出。T41 将当前工具链现场编出的完整 ELF 与该版本对应的已校验快照逐字节比对，并核对实际测试固件内的五段机器码。--release 仅为本地严格测试开关，不做联网发布。缺 GCC 时 T41 记为 SKIP，严格模式返回非零。使用不受支持的编译器必须显式改选已验证的预编译路径，不能在源码构建失败后自动伪装成成功。

## 无 GCC 构建

从下列两条中选一条，在无 ARM GCC 的新目录中运行，然后同样运行回滚构建与不带 --release 的测试。无 GCC 时普通默认构建选择预编译参考件 `framesync_v3p.elf`（当前已统一为 GCC 14.2.1 快照）。预编译路径检查 C、LD、ELF 和版本文件名；源码发生变化后需先重编并重新审定参考值。

    python -B build_v11700_framesync.py --precompiled
    python -B build_v11700_framesync.py --precompiled --elf framesync_v3p-gcc14.elf

不同编译器通常会生成不同指令与布局，不可随意跨版本混用参考 ELF，也不能仅以版本字符串相同判定固件相同（注：本预发布版已将下方两个参考文件统一为同一份经 GCC 14.2.1 校验的 ELF 快照，故二者 SHA-256 相同）。严禁扩大 SRAM 槽位。以下为复现目标，不替代本机验证。

|ARM GCC|参考文件|hot / cmd / spi / pll / aux (B)|总计|
|---|---|---|---|
|12.2.1（当前与 14.2.1 统一）|framesync_v3p.elf|720 / 784 / 768 / 736 / 768|3776|
|14.2.1|framesync_v3p-gcc14.elf|720 / 784 / 768 / 736 / 768|3776|
|各上限|固定链接布局（5 槽位）|832 / 800 / 812 / 810 / 784|4038|

## 行为要求

冷启动关闭，1/2/4K 自动，8K 仅显式授权。提前量参考读取起点；配置范围 6..60 μs，有效目标受帧周期减 12 μs 的上限约束。0x80 表示待恢复，不能当成操作完成。STOPPED 不来时保持隔离，运动输出可能持续中断。20 ms 丢边窗口按有效评估拍计数，8K 每个 500 μs 宏槽只计第 0 和 2 子槽。禁止用内部锁定位替代外部时序测量。

T38 分开模拟切有线、仅 RF 停用、两者同时发生，覆盖两种 8K 模式、13 个时点，共 78 组，检查捕获外设和原厂周期是否恢复。T39 验证延迟关闭与清故障，T40 验证 CRLF 换行兼容。T41 比较本地编译结果，预编译路径不能替代它。

## SHA-256 对照

下表包含自备输入及本地生成文件的校验值，不代表这些程序随包分发。

    official.exe  80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332
    framesync_v3p.elf  c0c026c3db9b76a21870983316bce8778245c6b0e66d3a3e4583770c49869924
    framesync_v3p-gcc14.elf  c0c026c3db9b76a21870983316bce8778245c6b0e66d3a3e4583770c49869924
    14.2.1 / ViperV3Pro_v1.17.00_framesync_preview.exe  bc2d5e79e16e40672ba6c459549df5203bf7d1a76895485aef7203c822e270f6
    ViperV3Pro_Official_Stock_v1.14.00_Rollback.exe  00f093862c52cf16ae65b6db29328baee78d7b1f1e880c7e90a80678b58fdabb

<!-- LEGAL-NOTICE:START -->
## 安全红线与免责声明 / Safety Redline & Disclaimer
- **刷前四项自检**：① 核对精确型号与 USB PID（严禁跨型号混刷）；② 校验文件 SHA-256；③ 备好原厂回滚包；④ 知晓刷写可能导致保修失效或设备变砖，风险自担。
- **非官方与零原厂二进制 / Non-Affiliation & No Binaries**：独立社区研究项目，与 Razer Inc. 及 PixArt Imaging 无隶属关系，不含亦不分发任何受版权保护的原厂固件镜像；依据本仓 [LICENSE](LICENSE)（非商用许可）按原样（AS-IS）提供，反作弊与赛事合规由用户自负。
- **免费防骗 / Free & Anti-Scam**：完整源码与脚本均在 GitHub 免费获取，严禁商用与二手平台付费倒卖；作者不提供付费售后，请警惕二次打包篡改。
- **权利人通道与完整条款 / Contact & Full Terms**：权利人如有异议请通过 [GitHub Issues](https://github.com/qimosakuyu/ViperV3ProFirmwareTools/issues) 联系核实处理；完整条款见 [DISCLAIMER.md](https://github.com/qimosakuyu/qimosakuyu/blob/main/DISCLAIMER.md)。
<!-- LEGAL-NOTICE:END -->

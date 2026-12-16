# Viper Firmware Tools

**仅适用于毒蝰 V3 Pro（RZ01-0512 / 00C0、00C1）。** 不适用于 Viper V3 HyperSpeed、Viper V4 或其他型号。

[打开 v1.16.00 r4 实验发布](https://github.com/qimosakuyu/ViperFirmwareTools/releases/tag/v1.16.00-r4) · [雷蛇官方输入下载页](https://mysupport.razer.com/app/answers/detail/a_id/14169) · [RazerConfig 各选项说明](https://github.com/qimosakuyu/RazerConfig/releases/tag/v1.0.3#高级传感器逐档说明)

## 毒蝰 V3 Pro 专属功能与取舍

| 功能 | 有什么用 | 注意什么 |
|---|---|---|
| 14 张传感器模式表压缩 | 保留仿真中观察到的原表操作序列，腾出 10,922 B Flash | 不代表采样延迟或续航变好。离线对照 1,920 次操作零差异。 |
| 切档和唤醒后的设置重放 | 在已挂钩的重新初始化路径尝试恢复已登记设置；表满明确报失败 | 依赖运行时内存，可能被后续模式覆盖；不要理解为断电永久保存或所有档位都保证保持。 |
| 20K、CPI 降档和 Motion Sync | 分开比较采样配方、慢移表现及回报节奏 | 高帧可能更耗电；20K 不是 USB 回报率，Motion Sync 也不是三端锁相。 |
| 落地平滑、静止死区与高 DPI 平滑 | 在读回支持时分别比较落垫响应、微动门槛与高 DPI 滤波 | 滤波越轻更可能暴露抖动；不要把档位标签当作实测延迟。 |
| 保留接收器原厂载荷 | 变更集中在鼠标 Dev2；Dev1 / Flash1 与官方输入载荷一致 | 不升级或改写无线协议，不增加接收器帧同步。连接、低电和灯效能力由原设备决定。 |

**这是实验补丁，不是硬件帧同步版本。** 未完成真机刷写、唤醒与降级回滚验收。此前 v1.15.09 的 GUI 与固定补丁保留在[旧版发布](https://github.com/qimosakuyu/ViperFirmwareTools/releases/tag/v1.15.09)，不要用旧 GUI 合成 r4。遇到刷写失败不要连续重试。

> 炼狱蝰蛇 V3 有线版已移至[独立仓库](https://github.com/qimosakuyu/DeathAdderV3WiredFirmwareTools)。

## 下载与离线生成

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

`build_v11600.py` 构建 r4，`build_v3p_rollback_r3.py` 构建对应的旧版原厂载荷回退候选，`build_v11509.py` 保留作为旧版及共同解析依赖。本次拆仓未修改固件字节。

已确认 **73 项离线检查通过**，包括 14 张表、1,920 次操作零差异；单机型合成脚本对 Livehook 和回退输出的 SHA-256 分别与原 r4 一致。这个仓库只发布自有工具和差分补丁，不分发厂商固件或合成更新器。
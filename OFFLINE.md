# ViperV3Pro · 2026-12-30 离线批次 / Offline inventory

未做真机验证。以下仅核对本批本地文件，不代表所有历史版本或其他构建环境。非官方项目，不提供厂商固件下载。

| 文件 / File | Bytes | SHA-256 | 证据 / Evidence |
|---|---:|---|---|
| `ViperV3Pro_Official_Stock_v1.14.00_Rollback.exe` | 5494490 | `00f093862c52cf16ae65b6db29328baee78d7b1f1e880c7e90a80678b58fdabb` | reference-match |
| `ViperV3Pro_v1.17.00_framesync_preview.exe` | 5491254 | `bc2d5e79e16e40672ba6c459549df5203bf7d1a76895485aef7203c822e270f6` | reference-match |

仅校验同名、同批次文件。PowerShell：`Get-FileHash -Algorithm SHA256 -LiteralPath 文件路径`。校验失败请停止使用。

**reference-match**：对应仓库既有 SHA-256，未在本轮重新构建。 / Matched the existing reference, not rebuilt in this round.

[本批清单](SHA256SUMS_OFFLINE.txt) · [机器可读记录](offline-bundle.json) · [仓库说明](README.md)

# Historical Release integrity notice — ViperV3ProFirmwareTools

- **Status:** HOLD — historical metadata conflict
- **Affected tag:** `v1.17.00-r3c`
- **Audit reference:** DENIA-GITHUB-REPAIR-ALL / R1 independent evidence, captured 2026-12-31
- **Scope:** metadata reconciliation only; no assertion that either candidate digest identifies a safe or valid firmware artifact.

## Recorded discrepancy

| Source location | Release body assertion | Attached evidence |
|---|---|---|
| Release body line 17 | SHA-256 `376f7cecd85d0fff050681a914e2157751fa44aea6e80474d2f12ebe3ed3dff3` (body does not identify which object this digest represents) | Attached `ViperV3Pro-v1.17.00-r3c-source.zip`: 68,688 B; SHA-256 `4ff980d14a6960d0a1c7409117628f66072bf71f7200abb6ff2b2834b3488ca8` |

## Required handling

1. The existing Release, tag, body, and attached assets are preserved unchanged. This notice does not rewrite history.
2. Do not treat the Release body digest as a valid asset checksum until the raw asset bytes and the complete checksum file have been independently re-fetched and hashed.
3. For entries where the attached evidence is a `SHA256SUMS_PACKAGES.txt` line, the right-hand value is the digest stated by that attached checksum file; it is **not** represented here as a directly computed executable digest.
4. Keep this tag on HOLD. Do not use this metadata discrepancy as proof that either binary is correct, flashable, recoverable, or safe.
5. A future corrected publication must use a new version/tag and include a fresh asset inventory, independently computed SHA-256 values, and an explicit supersession note. Do not overwrite or delete the historical Release.

## Evidence boundary

The values above reproduce the discrepancy recorded in the R1 evidence archive. They are not a fresh live re-fetch in this R2 commit. Before any release decision, independently re-read the current GitHub Release API response and download the exact raw assets to verify whether the conflict still exists.


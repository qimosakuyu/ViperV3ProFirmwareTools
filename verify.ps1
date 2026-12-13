# Real-file dual-mode integration checks. Never run the supplied firmware updaters.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$LivehookTarget,
    [Parameter(Mandatory = $true)][string]$RollbackTarget,
    [Parameter(Mandatory = $true)][string]$BuildDir,
    [Parameter(Mandatory = $true)][string]$Scratch
)
$ErrorActionPreference = 'Stop'

$srcHash = '80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332'
$liveHash = 'cb0f8ebd30981a822ded8728fe8f644e728a98adcfec21c970f139c4e3ed581c'
$rbkHash = '4f98c826eb38b07d3a2c99cf2b90fc3f096e09758af47585e6a6c4ecead2d935'

function Assert-FileDigest([string]$File, [string]$Expected) {
    $got = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
    if ($got -ne $Expected) {
        throw "Hash mismatch for ${File}: expected $Expected, got $got"
    }
}

Assert-FileDigest $Source $srcHash
Assert-FileDigest $LivehookTarget $liveHash
Assert-FileDigest $RollbackTarget $rbkHash

$resolvedBuild = (Resolve-Path -LiteralPath $BuildDir).Path
$checkExe = Join-Path $resolvedBuild 'check.exe'
if (-not (Test-Path -LiteralPath $checkExe -PathType Leaf)) {
    throw "check.exe not found inside BuildDir: $resolvedBuild"
}

$dir = (New-Item -ItemType Directory -Path (Join-Path $Scratch ([Guid]::NewGuid().ToString('N')))).FullName
$livePatch = Join-Path $dir 'repeat-livehook.patch'
$rbkPatch = Join-Path $dir 'repeat-rollback.patch'
$liveOut = Join-Path $dir 'verified-livehook.bin'
$rbkOut = Join-Path $dir 'verified-rollback.bin'
$badOut = Join-Path $dir 'rejected.bin'
$broken = Join-Path $dir 'damaged.patch'

# 1. Deterministic patch rebuild for both modes
& python (Join-Path $PSScriptRoot 'make_patch.py') --mode livehook $Source $LivehookTarget $livePatch
if ($LASTEXITCODE) { throw 'Livehook patch rebuild failed' }
Assert-FileDigest $livePatch (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'Viper.patch')).Hash

& python (Join-Path $PSScriptRoot 'make_patch.py') --mode rollback $Source $RollbackTarget $rbkPatch
if ($LASTEXITCODE) { throw 'Rollback patch rebuild failed' }
Assert-FileDigest $rbkPatch (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'ViperRollback.patch')).Hash

# 2. Negative checks: wrong source, damaged patch, cross-mode mismatch
$bytes = [IO.File]::ReadAllBytes($livePatch)
$bytes[76] = 0
[IO.File]::WriteAllBytes($broken, $bytes)

& $checkExe 0 $LivehookTarget $broken $badOut
if ($LASTEXITCODE -ne 2 -or (Test-Path -LiteralPath $badOut)) { throw 'Wrong input accepted' }

& $checkExe 0 $Source $broken $badOut
if ($LASTEXITCODE -ne 3 -or (Test-Path -LiteralPath $badOut)) { throw 'Damaged patch accepted' }

& $checkExe 0 $Source $rbkPatch $badOut
if ($LASTEXITCODE -ne 3 -or (Test-Path -LiteralPath $badOut)) { throw 'Cross-mode (0 + rollback patch) accepted' }

& $checkExe 1 $Source $livePatch $badOut
if ($LASTEXITCODE -ne 3 -or (Test-Path -LiteralPath $badOut)) { throw 'Cross-mode (1 + livehook patch) accepted' }

# 3. Positive end-to-end checks for both modes + duplicate refusal
& $checkExe 0 $Source $livePatch $liveOut
if ($LASTEXITCODE) { throw 'Livehook apply failed' }
Assert-FileDigest $liveOut $liveHash
& fc.exe /b $liveOut $LivehookTarget
if ($LASTEXITCODE) { throw 'Livehook byte comparison failed' }

& $checkExe 0 $Source $livePatch $liveOut
if ($LASTEXITCODE -ne 4) { throw 'Livehook duplicate destination accepted' }
Assert-FileDigest $liveOut $liveHash

& $checkExe 1 $Source $rbkPatch $rbkOut
if ($LASTEXITCODE) { throw 'Rollback apply failed' }
Assert-FileDigest $rbkOut $rbkHash
& fc.exe /b $rbkOut $RollbackTarget
if ($LASTEXITCODE) { throw 'Rollback byte comparison failed' }

& $checkExe 1 $Source $rbkPatch $rbkOut
if ($LASTEXITCODE -ne 4) { throw 'Rollback duplicate destination accepted' }
Assert-FileDigest $rbkOut $rbkHash

# 4. Re-verify all three reference files stayed untouched
Assert-FileDigest $Source $srcHash
Assert-FileDigest $LivehookTarget $liveHash
Assert-FileDigest $RollbackTarget $rbkHash

Write-Output "PASS dual-mode integration: $liveOut | $rbkOut"

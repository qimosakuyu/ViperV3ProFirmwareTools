[CmdletBinding()]
param([string]$Compiler = 'tcc', [string]$BuildDir = 'build')
$ErrorActionPreference = 'Stop'

function Assert-PeAmd64([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x44 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Not a valid PE file: $Path"
    }
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    $machine = [BitConverter]::ToUInt16($bytes, $peOff + 4)
    if ($machine -ne 0x8664) {
        throw "Expected AMD64 PE (0x8664), got 0x$($machine.ToString('X4')): $Path"
    }
}

Push-Location -LiteralPath $PSScriptRoot
try {
    if (Test-Path -LiteralPath $Compiler -PathType Leaf) {
        $cc = (Resolve-Path -LiteralPath $Compiler).Path
    } else {
        $app = Get-Command $Compiler -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $app) { throw "Compiler not found: $Compiler. Add x64 tcc or MinGW gcc to PATH, or pass -Compiler <path>." }
        $cc = $app.Source
    }
    $name = [IO.Path]::GetFileNameWithoutExtension($cc)
    $flags = @('-Wall')
    if ($name -eq 'tcc') {
        $gui = '-Wl,-subsystem=gui'
        $shell = 'shell32.def'
        $libs = @('comdlg32.def', 'comctl32.def')
    } elseif ($name -match '(^|-)gcc(-[0-9.]+)?$') {
        $gui = '-mwindows'
        $flags += @('-m64', '-O2', '-s')
        $shell = '-lshell32'
        $libs = @('-lcomdlg32', '-lcomctl32')
    } else {
        throw "Unsupported compiler $name. Use x64 tcc or MinGW gcc."
    }

    $dir = Join-Path $BuildDir ($name + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $dir = (New-Item -ItemType Directory -Path $dir).FullName
    $test = Join-Path $dir 'check.exe'
    $app = Join-Path $dir 'ViperPatcher.exe'

    & $cc @flags check.c $shell -o $test
    if ($LASTEXITCODE) { throw "Test compilation failed ($LASTEXITCODE)" }
    Assert-PeAmd64 $test
    & $test
    if ($LASTEXITCODE) { throw "Engine checks failed ($LASTEXITCODE)" }

    & $cc @flags $gui main.c engine.c $shell @libs -luser32 -lgdi32 -o $app
    if ($LASTEXITCODE) { throw "GUI compilation failed ($LASTEXITCODE)" }
    Assert-PeAmd64 $app

    Copy-Item -LiteralPath Viper.patch -Destination $dir
    Copy-Item -LiteralPath ViperRollback.patch -Destination $dir

    foreach ($lang in '--zh', '--en') {
        $p = Start-Process -FilePath $app -ArgumentList '--selftest', $lang -WindowStyle Hidden -PassThru
        if (-not $p.WaitForExit(30000)) { $p.Kill(); throw "Timeout $lang" }
        if ($p.ExitCode -ne 0) { throw "Selftest failed $lang ($($p.ExitCode))" }
        Write-Output "PASS --selftest $lang"
    }

    Copy-Item -LiteralPath $app -Destination (Join-Path $PSScriptRoot 'ViperPatcher.exe') -Force
    Write-Output $dir
    Get-FileHash -LiteralPath $app, (Join-Path $dir 'Viper.patch'), (Join-Path $dir 'ViperRollback.patch') |
        ForEach-Object { "$($_.Hash) $($_.Path)" }
} finally {
    Pop-Location
}

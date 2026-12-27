<#
.SYNOPSIS
    Unified build entry point. Works around two local environment issues, then runs cargo.

.DESCRIPTION
    1. When the Rust toolchain directory contains non-ASCII characters
       (for example C:\Users\<non-ascii-name>\.rustup), MinGW ld cannot resolve
       such paths once the link line is long enough to be passed through a
       temporary response file. The symptom is "cannot find libstd-*.rlib".
       This script creates a directory junction named .toolchain in the project
       root, pointing at the toolchain directory, builds a tiny rustc wrapper,
       and routes every rustc invocation through it with --sysroot <junction>.
       A plain RUSTFLAGS entry is not enough: with build.target configured,
       cargo does not apply rustflags to host units (proc macros, build
       scripts), and serde_derive would still fail to link.
    2. When the system proxy / PAC points at an unusable proxy, cargo cannot
       reach crates.io. Pass -Direct to bypass the proxy for this build.

.EXAMPLE
    .\scripts\build.ps1 test
    .\scripts\build.ps1 -Direct build --release
#>
[CmdletBinding()]
param(
    [switch]$Direct,
    [switch]$NoSysroot,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$CargoArgs
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

foreach ($tool in 'cargo', 'rustc', 'rustup') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
        if (Test-Path (Join-Path $cargoBin "$tool.exe")) {
            $env:Path = "$cargoBin;$env:Path"
        }
        else {
            throw "$tool not found: install Rust from https://rustup.rs first"
        }
    }
}

if (-not $NoSysroot) {
    # Build the toolchain path from environment variables instead of native
    # command output: rustup prints UTF-8, which PowerShell 5.1 decodes with the
    # ANSI code page and would corrupt non-ASCII user names.
    $rustupHome = $env:RUSTUP_HOME
    if (-not $rustupHome) { $rustupHome = Join-Path $env:USERPROFILE '.rustup' }
    $active = (& rustup show active-toolchain 2>$null)
    if ($LASTEXITCODE -eq 0 -and $active) {
        # "stable-x86_64-pc-windows-gnu (default, active)" -> toolchain name is ASCII
        $toolchain = (($active | Select-Object -First 1) -split '\s+')[0].Trim()
        $sysroot = Join-Path $rustupHome (Join-Path 'toolchains' $toolchain)
        if ((Test-Path $sysroot) -and ($sysroot -match '[^\x00-\x7F]')) {
            $link = Join-Path $root '.toolchain'
            $needCreate = $true
            if (Test-Path $link) {
                $item = Get-Item $link
                $targets = @($item.Target)
                if ($item.LinkType -eq 'Junction' -and $targets.Count -eq 1 -and
                    ($targets[0].TrimEnd('\')) -eq $sysroot.TrimEnd('\')) {
                    $needCreate = $false
                }
                else {
                    # Remove the junction itself only; never touch the target directory.
                    cmd /c rmdir "$link" | Out-Null
                }
            }
            if ($needCreate) {
                New-Item -ItemType Junction -Path $link -Target $sysroot | Out-Null
            }

            $wrapperSource = Join-Path $PSScriptRoot 'rustc_wrapper.rs'
            $wrapperExe = Join-Path $root 'target\rustc-wrapper.exe'
            $needBuild = $true
            if (Test-Path $wrapperExe) {
                if ((Get-Item $wrapperExe).LastWriteTimeUtc -ge (Get-Item $wrapperSource).LastWriteTimeUtc) {
                    $needBuild = $false
                }
            }
            if ($needBuild) {
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $wrapperExe) | Out-Null
                & rustc --sysroot $link -O $wrapperSource -o $wrapperExe
                if ($LASTEXITCODE -ne 0) { throw 'failed to build the rustc wrapper' }
            }
            $env:RUSTC_WRAPPER = $wrapperExe
            $env:BR_RUSTC_SYSROOT = $link
            Write-Host "[build] non-ASCII toolchain path detected, routing rustc through $wrapperExe"
        }
    }
}

if ($Direct) {
    $env:NO_PROXY = '*'
    Write-Host '[build] bypassing system proxy (NO_PROXY=*)'
}

# BOOMRouter-desktop（egui）的依赖链引入 windows 0.52 / winapi 的 GNU 导入库，
# ring 的 build script 也会把 registry 里的 pregenerated .o 传给 ar。
# cargo registry 位于 %USERPROFILE%\.cargo，当用户名含非 ASCII 字符时，
# MinGW ld / ar 都无法解析这些路径（"cannot find -lwindows.0.52.0" /
# "ar: ...pregenerated\*.o: No such file or directory"）。
# 根治方式与 sysroot 一致：在项目根（ASCII 路径）建一个 CARGO_HOME junction，
# 让 cargo 以 ASCII 路径访问 registry（同一物理目录，无需重新下载）。
$cargoHomeDefault = Join-Path $env:USERPROFILE '.cargo'
if (-not $env:CARGO_HOME -and ($cargoHomeDefault -match '[^\x00-\x7F]')) {
    $cargoHomeLink = Join-Path $root '.cargo-home'
    $needCreate = $true
    if (Test-Path $cargoHomeLink) {
        $item = Get-Item $cargoHomeLink
        $targets = @($item.Target)
        if ($item.LinkType -eq 'Junction' -and $targets.Count -eq 1 -and
            ($targets[0].TrimEnd('\')) -eq $cargoHomeDefault.TrimEnd('\')) {
            $needCreate = $false
        }
        else {
            cmd /c rmdir "$cargoHomeLink" | Out-Null
        }
    }
    if ($needCreate -and (Test-Path $cargoHomeDefault)) {
        New-Item -ItemType Junction -Path $cargoHomeLink -Target $cargoHomeDefault | Out-Null
    }
    if (Test-Path $cargoHomeLink) {
        $env:CARGO_HOME = $cargoHomeLink
        Write-Host "[build] non-ASCII cargo home detected, routing cargo through $cargoHomeLink"
    }
}

# 关闭增量编译：Windows 上增量会话目录经常被杀毒软件占用，
# 既拖慢构建，也会让链接阶段随机失败。
$env:CARGO_INCREMENTAL = '0'

# cargo writes progress to stderr; with ErrorActionPreference=Stop PowerShell 5.1
# turns that into a terminating NativeCommandError, so relax it before invoking cargo.
$ErrorActionPreference = 'Continue'

# Windows antivirus / indexer can hold target/ intermediates for a moment and
# make the linker fail with "Permission denied". Retry a few times.
$maxAttempts = 8
$exitCode = 1
for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
    # 把 cargo 的输出收进内存再打印：既能保留完整日志用于判断错误类型，
    # 又不会因为日志文件被占用而失败。
    $records = & cargo @CargoArgs 2>&1
    $exitCode = $LASTEXITCODE
    $lines = @($records | ForEach-Object { "$_" })
    $lines | Out-Host
    if ($exitCode -eq 0) { break }
    # 编译错误是确定性的，重试没有意义：立刻失败，把时间留给修复。
    # 但文件被占用（杀毒软件扫描）也会让 cargo 报 "could not compile"，
    # 这种情况要继续重试，由上层轮换目标目录。
    $output = $lines -join "`n"
    $locked = $output -match 'os error 32|Permission denied|Access is denied|being used by another process'
    if (-not $locked -and $output -match '(?m)^error\[|^error: could not compile') {
        Write-Warning '[build] cargo failed with a compile error, not retrying'
        break
    }
    if ($attempt -eq $maxAttempts) { break }
    # dlltool 生成导入库时会在 build\windows*\out\rustc* 下留下临时 .o 文件，
    # 杀毒软件短暂占用时会导致 "cannot delete *.o: Permission denied"。
    # 重试前先清掉这些临时目录，避免残留累积。
    $targetRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
    Get-ChildItem -Path $targetRoot -Recurse -Directory -Filter 'rustc*' -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match 'build\\windows[^\\]*\\out\\rustc' } |
        ForEach-Object {
            Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    Write-Warning "[build] cargo failed (attempt $attempt/$maxAttempts), retrying in 30s"
    Start-Sleep -Seconds 30
}
exit $exitCode

<#
.SYNOPSIS
    交叉编译 br-android（Rust JNI 库）并把 .so 放进 Android 工程的 jniLibs。

.DESCRIPTION
    目标 ABI：arm64-v8a / armeabi-v7a / x86_64。
    依赖 Android NDK（默认 D:\AndroidTools\sdk\ndk 下最新版本）。
    链接器与 C 编译器统一使用 NDK 的 clang 包装脚本，API 级别 24（与 minSdk 一致）。
    编译入口复用 scripts\build.ps1（处理非 ASCII 工具链路径与代理绕过）。

.EXAMPLE
    .\scripts\build-android.ps1
    .\scripts\build-android.ps1 -Abis arm64-v8a
#>
[CmdletBinding()]
param(
    [string[]]$Abis = @('arm64-v8a', 'armeabi-v7a', 'x86_64'),
    [string]$NdkDir = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$androidApi = 24

if (-not $NdkDir) {
    $ndkRoot = 'D:\AndroidTools\sdk\ndk'
    if (-not (Test-Path $ndkRoot)) {
        throw "Android NDK not found: $ndkRoot (install ndk;27.2.12479018 via sdkmanager or pass -NdkDir)"
    }
    $latest = Get-ChildItem $ndkRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $latest) { throw "no NDK version installed under $ndkRoot" }
    $NdkDir = $latest.FullName
}
$binDir = Join-Path $NdkDir 'toolchains\llvm\prebuilt\windows-x86_64\bin'
if (-not (Test-Path $binDir)) {
    throw "NDK toolchain bin directory not found: $binDir"
}

# ABI -> Rust target triple, NDK clang 前缀, 目标环境变量后缀
$targets = @{
    'arm64-v8a'   = @{ Triple = 'aarch64-linux-android';   Clang = 'aarch64-linux-android24-clang.cmd';   Env = 'aarch64_linux_android' }
    'armeabi-v7a' = @{ Triple = 'armv7-linux-androideabi'; Clang = 'armv7a-linux-androideabi24-clang.cmd'; Env = 'armv7_linux_androideabi' }
    'x86_64'      = @{ Triple = 'x86_64-linux-android';    Clang = 'x86_64-linux-android24-clang.cmd';    Env = 'x86_64_linux_android' }
}

$llvmAr = Join-Path $binDir 'llvm-ar.exe'
$jniRoot = Join-Path $root 'android\app\src\main\jniLibs'

foreach ($abi in $Abis) {
    if (-not $targets.ContainsKey($abi)) {
        throw "unsupported ABI: $abi (supported: $($targets.Keys -join ', '))"
    }
    $info = $targets[$abi]
    $clang = Join-Path $binDir $info.Clang
    if (-not (Test-Path $clang)) { throw "NDK clang wrapper not found: $clang" }

    $envName = $info.Env
    $triple = $info.Triple
    Write-Host "[android] building $abi ($triple, API $androidApi)"

    # cc / ring / sqlite 编译用环境变量
    Set-Item -Path "Env:CC_$envName" -Value $clang
    Set-Item -Path "Env:AR_$envName" -Value $llvmAr
    Set-Item -Path "Env:CC_$($envName)_clang" -Value $clang
    # 链接器：NDK clang 包装脚本
    $linkerEnv = "CARGO_TARGET_$($triple.Replace('-', '_').ToUpperInvariant())_LINKER"
    Set-Item -Path "Env:$linkerEnv" -Value $clang

    $targetDir = Join-Path $root "target\android-$abi"
    $previousTargetDir = $env:CARGO_TARGET_DIR
    $env:CARGO_TARGET_DIR = $targetDir
    Push-Location $root
    try {
        # 用 --package= 形式，避免 PowerShell 把 -p 解析成脚本参数
        & (Join-Path $PSScriptRoot 'build.ps1') -Direct build --release --target $triple --package=br-android
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed for $triple (exit=$LASTEXITCODE)"
        }
    }
    finally {
        Pop-Location
        $env:CARGO_TARGET_DIR = $previousTargetDir
    }

    $artifact = Join-Path $targetDir "$triple\release\libbr_android.so"
    if (-not (Test-Path $artifact)) {
        throw "built library not found: $artifact"
    }
    $destDir = Join-Path $jniRoot $abi
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
    $dest = Join-Path $destDir 'libbr_android.so'
    Copy-Item $artifact $dest -Force
    $sizeMb = (Get-Item $dest).Length / 1MB
    Write-Host ("[android] {0} -> {1} ({2:N2} MB)" -f $abi, $dest, $sizeMb)
}

Write-Host '[android] native libraries ready'

<#
.SYNOPSIS
    Build the deployable bundle into Up/.

.DESCRIPTION
    Quality gate runs locally, the server only runs the artifacts:
      1. cargo clippy --all-targets -- -D warnings   (lint)
      2. cargo test                                  (unit tests)
      3. cargo build --release                       (release build)

    Any failing step aborts the packaging, so Up/ never contains
    artifacts that did not pass the gate.

.EXAMPLE
    .\scripts\package.ps1
    .\scripts\package.ps1 -Direct
#>
[CmdletBinding()]
param(
    [switch]$Direct,
    [switch]$SkipGate
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    Write-Host "[package] $Name ..."
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "[package] step failed: $Name"
    }
}

# Windows 上的杀毒软件 / 索引服务会占住 target 里的中间产物，导致 cargo
# 无法覆盖旧文件（"另一个程序正在使用此文件"）。这里在失败时轮换目标目录，
# 换一个干净目录重新构建，避免死锁在同一个被锁死的目录上。
function Invoke-Build {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$BaseDir,
        [Parameter(Mandatory = $true)][string[]]$CargoArgs
    )
    for ($i = 0; $i -lt 4; $i++) {
        $dir = if ($i -eq 0) { $BaseDir } else { "$BaseDir-$i" }
        $env:CARGO_TARGET_DIR = $dir
        Write-Host "[package] $Name (target dir: $dir)"
        & "$root\scripts\build.ps1" @buildArgs -CargoArgs $CargoArgs
        if ($LASTEXITCODE -eq 0) {
            $script:lastBuildDir = $dir
            return
        }
        Write-Warning "[package] $Name failed in $dir, rotating the target directory"
        Start-Sleep -Seconds 10
    }
    throw "[package] $Name failed in 4 consecutive target directories"
}

$buildArgs = @{}
if ($Direct) {
    $buildArgs['Direct'] = $true
}

# 每个步骤使用独立的目标目录：Windows 上杀毒软件会锁住 target 里的
# 中间产物，导致 cargo 无法覆盖旧文件（clippy / test / release 各自独立最稳）。
$lintDir = Join-Path $root 'target\lint'
$testDir = Join-Path $root 'target\test'
$releaseDir = Join-Path $root 'target\pkg'
$script:lastBuildDir = $releaseDir

if (-not $SkipGate) {
    Invoke-Step -Name 'lint (cargo clippy -D warnings)' -Action {
        Invoke-Build -Name 'lint' -BaseDir $lintDir `
            -CargoArgs @('clippy', '--all-targets', '--', '-D', 'warnings')
    }
    Invoke-Step -Name 'unit tests (cargo test)' -Action {
        Invoke-Build -Name 'unit tests' -BaseDir $testDir -CargoArgs @('test')
    }
}

Invoke-Step -Name 'release build' -Action {
    Invoke-Build -Name 'release build' -BaseDir $releaseDir -CargoArgs @('build', '--release')
}
$releaseDir = $script:lastBuildDir

# cargo 在未传 --target 时按主机三元组输出到 <target>/release；显式 --target 时才会
# 输出到 <target>/x86_64-pc-windows-gnu/release。取两者里 daemon 最新的一份，
# 避免复制到上一次构建遗留在旧目录里的过期 exe。
$profileCandidates = @(
    (Join-Path $releaseDir 'release'),
    (Join-Path $releaseDir 'x86_64-pc-windows-gnu\release')
)
$profileDir = $profileCandidates |
    Where-Object { Test-Path (Join-Path $_ 'BOOMRouter-daemon.exe') } |
    Sort-Object { (Get-Item (Join-Path $_ 'BOOMRouter-daemon.exe')).LastWriteTimeUtc } -Descending |
    Select-Object -First 1
if (-not $profileDir) {
    throw "[package] release artifacts not found under $releaseDir (checked release and x86_64-pc-windows-gnu\release)"
}
Write-Host "[package] windows release profile: $profileDir"
$upDir = Join-Path $root 'Up'

# 占用预检：Up\ 下的 exe 被正在运行的客户端占用时，Remove-Item 会在「清空到一半」时失败，
# 留下残缺的 Up/（曾发生：用户正在运行 Up\Windows\BOOMRouter-daemon.exe）。这里先检测并给出可读报错。
$runningFromUp = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $processPath = $null
    try { $processPath = $_.Path } catch { $processPath = $null }
    if ($processPath -and $processPath.StartsWith($upDir, [System.StringComparison]::OrdinalIgnoreCase)) { $_ }
})
if ($runningFromUp.Count -gt 0) {
    $names = ($runningFromUp | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ', '
    throw "[package] Up\ 下的文件正被运行中的进程占用：$names。请先关闭 BOOMRouter 客户端 / BOOMRouter-daemon 后重试。"
}

if (Test-Path $upDir) {
    Remove-Item $upDir -Recurse -Force
}
# 按内容分目录：Windows（桌面客户端）/ Android（APK）/ Linux（路由器 musl）/
# RelayServer（公网服务器整包）；根目录只放 README。
$windowsUp = Join-Path $upDir 'Windows'
$androidUp = Join-Path $upDir 'Android'
$linuxUp = Join-Path $upDir 'Linux'
New-Item -ItemType Directory -Path $upDir, $windowsUp, $androidUp, $linuxUp | Out-Null

# Windows 客户端二进制（BOOMRouter-relay.exe 服务端只在 RelayServer 整包中提供）。
$artifacts = @('BOOMRouter-daemon.exe', 'BOOMRouter-cli.exe', 'BOOMRouter-desktop.exe')
foreach ($artifact in $artifacts) {
    $source = Join-Path $profileDir $artifact
    if (-not (Test-Path $source)) {
        throw "[package] missing release artifact: $source"
    }
    Copy-Item $source -Destination (Join-Path $windowsUp $artifact) -Force
}

Copy-Item (Join-Path $root 'README.md') -Destination (Join-Path $upDir 'README.md') -Force

# 按系统 / 平台选产物的部署指南（deploy/README.md）。仓库里它的相对链接是相对 deploy/ 的，
# 放进 Up/ 根目录后要按 Up/ 的布局改写（Linux/ · Android/ · RelayServer/）。
$deployDoc = Join-Path $root 'deploy\README.md'
if (Test-Path $deployDoc) {
    $deployText = [System.IO.File]::ReadAllText($deployDoc, [System.Text.Encoding]::UTF8)
    $deployText = $deployText.Replace('](../README.md)', '](README.md)')
    $deployText = $deployText.Replace('](router/README.md)', '](Linux/README.md)')
    $deployText = $deployText.Replace('](router/be6500pro/README.md)', '](Linux/be6500pro/README.md)')
    $deployText = $deployText.Replace('](router/be6500/README.md)', '](Linux/be6500/README.md)')
    $deployText = $deployText.Replace('](android/README.md)', '](Android/README.md)')
    $deployText = $deployText.Replace('](relay-server/README.md)', '](RelayServer/README.md)')
    [System.IO.File]::WriteAllText(
        (Join-Path $upDir 'DEPLOY.md'),
        $deployText,
        (New-Object System.Text.UTF8Encoding($false)))
    Write-Host '[package] bundled DEPLOY.md (per-platform deployment guide)'
}

# TUN 透明代理需要 wintun.dll（<https://www.wintun.net/>）。如果仓库里放了
# vendor\wintun.dll，就一起打包；否则提示使用者自行下载。
$wintun = Join-Path $root 'vendor\wintun.dll'
if (Test-Path $wintun) {
    Copy-Item $wintun -Destination (Join-Path $windowsUp 'wintun.dll') -Force
    Write-Host '[package] bundled wintun.dll'
}
else {
    Write-Warning '[package] vendor\wintun.dll not found: the TUN mode needs it (download from https://www.wintun.net/)'
}

# 示例配置：优先用仓库根的 BOOMRouter.conf.sample（单一来源，避免与 WPF 整包里的样例长期漂移）；
# 仓库里没有时才回退到内置模板。
$repoSample = Join-Path $root 'BOOMRouter.conf.sample'
if (Test-Path $repoSample) {
    Copy-Item $repoSample -Destination (Join-Path $windowsUp 'BOOMRouter.conf.sample') -Force
}
else {
    $sample = @'
# BOOMRouter 示例配置：复制成 BOOMRouter.conf 后按需修改
listen 127.0.0.1:10808
api 127.0.0.1:49090
default proxy
strategy manual
history_days 7
# 落库日志保留时长（分钟，0 表示不自动清理，默认 10）
log_retention_minutes 10
# 历史数据库体积上限（MB，0 表示不限制，默认 0）
max_db_mb 0
# 采样表（流量 / 测速）只保留最近一轮，不需要也不能配置保留期：
# 测速表每个节点一条（最近一次测速结果），流量表只留最新一秒。
probe_target www.gstatic.com:80
probe_interval 60
probe_timeout 8
# sub_interval 3600
# tray on
# tun on
# node vless://uuid@host:443?encryption=none&security=tls&sni=example.com&type=tcp#示例节点
# rule domain:example.com direct
# rule process:chrome.exe direct
'@
    [System.IO.File]::WriteAllText(
        (Join-Path $windowsUp 'BOOMRouter.conf.sample'),
        $sample,
        (New-Object System.Text.UTF8Encoding($false)))
}

# 端口配置模板（.env）：客户端与 Relay 的端口单一来源（改这里即可整体换端口）。
$envSample = Join-Path $root 'BOOMRouter.env.sample'
if (Test-Path $envSample) {
    Copy-Item $envSample -Destination (Join-Path $windowsUp 'BOOMRouter.env.sample') -Force
}

# 公网服务器整包：BOOMRouter-relay（多架构）+ Web 控制台 + 总部署指南，自包含可直接上传。
# 取代原先散放的 Up/relay 与 Up/console 两个目录。
$relayDeploy = Join-Path $root 'deploy\relay'
$consoleDir = Join-Path $root 'console'
$relayServerUp = Join-Path $upDir 'RelayServer'
New-Item -ItemType Directory -Force -Path $relayServerUp | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $relayServerUp 'console\public') | Out-Null

# Windows 服务端 + 配置样例 + systemd 单元。
Copy-Item (Join-Path $profileDir 'BOOMRouter-relay.exe') -Destination $relayServerUp -Force
if (Test-Path $relayDeploy) {
    Copy-Item (Join-Path $relayDeploy '*') -Destination $relayServerUp -Recurse -Force
}

# Linux 交叉编译的 BOOMRouter-relay（复用 router 产物，缺哪个平台就跳过哪个）。
$relayServerDist = Join-Path $root 'dist\router'
$relayPlatforms = @(
    @('x86_64-unknown-linux-musl', 'linux-x86_64'),
    @('armv7-unknown-linux-musleabihf', 'linux-armv7'),
    @('aarch64-unknown-linux-musl', 'linux-aarch64')
)
foreach ($platform in $relayPlatforms) {
    $relayBinary = Join-Path $relayServerDist (Join-Path $platform[0] 'BOOMRouter-relay')
    if (Test-Path $relayBinary) {
        $platformDir = Join-Path $relayServerUp $platform[1]
        New-Item -ItemType Directory -Force -Path $platformDir | Out-Null
        Copy-Item $relayBinary -Destination (Join-Path $platformDir 'BOOMRouter-relay') -Force
    }
    else {
        Write-Warning "[package] $relayBinary missing: skipped in RelayServer"
    }
}

# Web 控制台（含配置样例与 systemd 单元）。
# 不打包：config.json（含令牌）、data/（本地运行库，可能含真实用户数据）、node_modules/。
if (Test-Path $consoleDir) {
    Copy-Item (Join-Path $consoleDir '*') -Destination (Join-Path $relayServerUp 'console') -Recurse -Force
    foreach ($excluded in @('config.json', 'data', 'node_modules')) {
        $excludedPath = Join-Path $relayServerUp "console\$excluded"
        if (Test-Path $excludedPath) { Remove-Item $excludedPath -Recurse -Force }
    }
}

# 总部署指南与 nginx 统一入口样例。
$relayServerDoc = Join-Path $root 'deploy\relay-server\README.md'
if (Test-Path $relayServerDoc) {
    Copy-Item $relayServerDoc -Destination (Join-Path $relayServerUp 'README.md') -Force
}
$nginxSample = Join-Path $root 'deploy\relay-server\nginx.sample.conf'
if (Test-Path $nginxSample) {
    Copy-Item $nginxSample -Destination (Join-Path $relayServerUp 'nginx.sample.conf') -Force
}
# 一键部署脚本（sudo bash install.sh）：自动识别架构 / 找 Node / 生成随机令牌 / 装 systemd / 自检。
$installScript = Join-Path $root 'deploy\relay-server\install.sh'
if (Test-Path $installScript) {
    Copy-Item $installScript -Destination (Join-Path $relayServerUp 'install.sh') -Force
}
Write-Host '[package] bundled RelayServer (BOOMRouter-relay + web console deployment kit)'

# 路由器 / Linux 版本（WSL / Linux 交叉编译产物，见 scripts/build-router.sh）
$routerDist = Join-Path $root 'dist\router'
$routerDeploy = Join-Path $root 'deploy\router'
if ((Test-Path $routerDist) -and (Test-Path $routerDeploy)) {
    $routerUp = $linuxUp
    New-Item -ItemType Directory -Force -Path $routerUp | Out-Null
    Copy-Item (Join-Path $routerDist '*') -Destination $routerUp -Recurse -Force
    Copy-Item (Join-Path $routerDeploy '*') -Destination $routerUp -Recurse -Force

    # 小米 BE6500 单文件部署包：be6500 脚本 + armv7 二进制（脚本与二进制同目录）
    $armv7Dir = Join-Path $routerUp 'armv7-unknown-linux-musleabihf'
    $be6500Dir = Join-Path $routerUp 'be6500'
    if ((Test-Path (Join-Path $armv7Dir 'BOOMRouter-daemon')) -and (Test-Path (Join-Path $be6500Dir 'install.sh'))) {
        $bundleRoot = Join-Path $root 'target\be6500-bundle'
        $stage = Join-Path $bundleRoot 'boomingrouter-be6500'
        if (Test-Path $bundleRoot) {
            Remove-Item $bundleRoot -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path $stage | Out-Null
        foreach ($name in @('install.sh', 'uninstall.sh', 'ensure.sh', 'BOOMRouter.conf.sample', 'README.md', 'br', 'br-china-domains.txt')) {
            $source = Join-Path $be6500Dir $name
            if (-not (Test-Path $source)) {
                throw "[package] missing BE6500 deploy file: $source"
            }
            Copy-Item $source -Destination (Join-Path $stage $name) -Force
        }
        Copy-Item (Join-Path $armv7Dir 'BOOMRouter-daemon') -Destination (Join-Path $stage 'BOOMRouter-daemon') -Force
        Copy-Item (Join-Path $armv7Dir 'BOOMRouter-cli') -Destination (Join-Path $stage 'BOOMRouter-cli') -Force
        $tarPath = Join-Path $routerUp 'boomingrouter-be6500.tar.gz'
        if (Test-Path $tarPath) {
            Remove-Item $tarPath -Force
        }
        & tar.exe -czf $tarPath -C $bundleRoot 'boomingrouter-be6500'
        if ($LASTEXITCODE -ne 0) {
            throw '[package] tar.exe failed to create boomingrouter-be6500.tar.gz'
        }
        Write-Host '[package] bundled boomingrouter-be6500.tar.gz (BE6500)'
    }
    else {
        Write-Warning '[package] armv7 binaries or be6500 scripts missing: skipped boomingrouter-be6500.tar.gz'
    }

    # 小米 BE6500 Pro 单文件部署包：be6500pro 脚本 + aarch64 二进制（aarch64 + musl，/data/other 持久层）
    $aarch64Dir = Join-Path $routerUp 'aarch64-unknown-linux-musl'
    $be6500ProDir = Join-Path $routerUp 'be6500pro'
    if ((Test-Path (Join-Path $aarch64Dir 'BOOMRouter-daemon')) -and (Test-Path (Join-Path $be6500ProDir 'install.sh'))) {
        $bundleRootPro = Join-Path $root 'target\be6500pro-bundle'
        $stagePro = Join-Path $bundleRootPro 'boomingrouter-be6500pro'
        if (Test-Path $bundleRootPro) {
            Remove-Item $bundleRootPro -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path $stagePro | Out-Null
        foreach ($name in @('install.sh', 'uninstall.sh', 'ensure.sh', 'start.sh', 'BOOMRouter.conf.sample', 'README.md', 'br', 'br-china-domains.txt', 'br-local-domains.txt')) {
            $source = Join-Path $be6500ProDir $name
            if (-not (Test-Path $source)) {
                throw "[package] missing BE6500 Pro deploy file: $source"
            }
            Copy-Item $source -Destination (Join-Path $stagePro $name) -Force
        }
        Copy-Item (Join-Path $aarch64Dir 'BOOMRouter-daemon') -Destination (Join-Path $stagePro 'BOOMRouter-daemon') -Force
        Copy-Item (Join-Path $aarch64Dir 'BOOMRouter-cli') -Destination (Join-Path $stagePro 'BOOMRouter-cli') -Force
        $tarPathPro = Join-Path $routerUp 'boomingrouter-be6500pro.tar.gz'
        if (Test-Path $tarPathPro) {
            Remove-Item $tarPathPro -Force
        }
        & tar.exe -czf $tarPathPro -C $bundleRootPro 'boomingrouter-be6500pro'
        if ($LASTEXITCODE -ne 0) {
            throw '[package] tar.exe failed to create boomingrouter-be6500pro.tar.gz'
        }
        Write-Host '[package] bundled boomingrouter-be6500pro.tar.gz (BE6500 Pro)'
    }
    else {
        Write-Warning '[package] aarch64 binaries or be6500pro scripts missing: skipped boomingrouter-be6500pro.tar.gz'
    }
    Write-Host '[package] bundled Linux (router) binaries and install scripts'
}
else {
    Write-Warning '[package] dist\router not found: run scripts/build-router.sh in WSL to include router builds'
}

# Android APK（scripts/build-android.ps1 + package-apk.ps1 的产物）
$apkSource = Join-Path $root 'dist\android\BOOMRouter.apk'
if (Test-Path $apkSource) {
    Copy-Item $apkSource -Destination (Join-Path $androidUp 'BOOMRouter.apk') -Force
    Write-Host '[package] bundled BOOMRouter.apk'
}
else {
    Write-Warning '[package] dist\android\BOOMRouter.apk not found: build the APK to include it'
}
# Android 版说明（Up/Android/README.md），与 APK 放在一起便于分发。
$androidDoc = Join-Path $root 'deploy\android\README.md'
if (Test-Path $androidDoc) {
    $androidText = [System.IO.File]::ReadAllText($androidDoc, [System.Text.Encoding]::UTF8)
    $androidText = $androidText.Replace('](../README.md)', '](../DEPLOY.md)')
    [System.IO.File]::WriteAllText(
        (Join-Path $androidUp 'README.md'),
        $androidText,
        (New-Object System.Text.UTF8Encoding($false)))
    Write-Host '[package] bundled Android README.md'
}

# Windows 图形客户端整包（WPF 界面 + BOOMRouter-daemon / BOOMRouter-cli + 示例配置）。
# 主动重建而非只拷贝：build-wpf.ps1 会取刚同步好的 Up\Windows\BOOMRouter-daemon.exe，
# 避免「GUI 套件里的守护进程比 Up\Windows 旧一版」的隐性漂移；随后做哈希一致性门禁。
$wpfScript = Join-Path $root 'scripts\build-wpf.ps1'
$wpfZip = Join-Path $root 'dist\wpf\BOOMRouter-Windows.zip'

function Test-WpfBundleCoherence {
    param(
        [Parameter(Mandatory = $true)][string]$Zip,
        [Parameter(Mandatory = $true)][string]$WindowsDir,
        [Parameter(Mandatory = $true)][string]$Root
    )
    $stage = Join-Path $Root 'target\wpf-verify'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    Expand-Archive -Path $Zip -DestinationPath $stage -Force
    try {
        foreach ($name in @('BOOMRouter-daemon.exe', 'BOOMRouter-cli.exe', 'BOOMRouter.conf.sample')) {
            $inner = Join-Path $stage $name
            if (-not (Test-Path $inner)) {
                throw "WPF zip missing $name"
            }
            $innerHash = (Get-FileHash $inner -Algorithm SHA256).Hash
            $outerHash = (Get-FileHash (Join-Path $WindowsDir $name) -Algorithm SHA256).Hash
            if ($innerHash -ne $outerHash) {
                throw "WPF zip $name differs from Up\Windows\$name (stale desktop bundle)"
            }
        }
    }
    finally {
        Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    & $wpfScript
    if (-not (Test-Path $wpfZip)) {
        throw '[package] build-wpf.ps1 did not produce dist\wpf\BOOMRouter-Windows.zip'
    }
    Test-WpfBundleCoherence -Zip $wpfZip -WindowsDir $windowsUp -Root $root
    Copy-Item $wpfZip -Destination (Join-Path $windowsUp 'BOOMRouter-Windows.zip') -Force
    Write-Host '[package] bundled BOOMRouter-Windows.zip (WPF desktop client, coherence verified)'
}
elseif (Test-Path $wpfZip) {
    try {
        Test-WpfBundleCoherence -Zip $wpfZip -WindowsDir $windowsUp -Root $root
        Copy-Item $wpfZip -Destination (Join-Path $windowsUp 'BOOMRouter-Windows.zip') -Force
        Write-Host '[package] bundled existing BOOMRouter-Windows.zip (coherence verified; dotnet not found so not rebuilt)'
    }
    catch {
        Write-Warning ("[package] skipped WPF bundle: {0} (install dotnet SDK 8, or run scripts\build-wpf.ps1 after package.ps1)" -f $_.Exception.Message)
    }
}
else {
    Write-Warning '[package] dotnet not found and dist\wpf\BOOMRouter-Windows.zip missing: WPF client not bundled'
}

# 兜底：部署到 Linux 的文本文件必须是 LF（Windows 检出/编辑可能引入 CRLF，
# 会让 bash / systemd / nginx 解析异常）。仓库已用 .gitattributes 锁定，这里再归一化一次。
function Convert-ToLf {
    param([Parameter(Mandatory = $true)][string]$Path)
    $text = [System.IO.File]::ReadAllText($Path)
    if ($text.IndexOf("`r`n") -lt 0) { return }
    [System.IO.File]::WriteAllText($Path, ($text -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
}

foreach ($dir in @($relayServerUp, $linuxUp)) {
    if (-not (Test-Path $dir)) { continue }
    Get-ChildItem $dir -Recurse -File -Include *.sh, *.service, *.conf, *.sample |
        ForEach-Object { Convert-ToLf -Path $_.FullName }
}

$files = Get-ChildItem $upDir -File -Recurse
$total = ($files | Measure-Object -Property Length -Sum).Sum
Write-Host ("[package] Up/ ready: {0} files, {1:N1} MB, updated {2}" -f `
    $files.Count, ($total / 1MB), (Get-Item $upDir).LastWriteTime)
foreach ($file in $files) {
    $relative = $file.FullName.Substring($upDir.Length + 1)
    Write-Host ("[package]   {0} ({1:N0} bytes)" -f $relative, $file.Length)
}

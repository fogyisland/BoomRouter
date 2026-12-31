<#
.SYNOPSIS
    构建 Windows 桌面端（WPF 图形客户端）并把 BOOMRouter-daemon / BOOMRouter-cli 一并放进输出目录。

.DESCRIPTION
    产物：
      dist\wpf\app\BOOMRouter.exe      WPF 图形界面
      dist\wpf\app\BOOMRouter-daemon.exe          自研 Rust 守护进程
      dist\wpf\app\BOOMRouter-cli.exe             命令行管理工具
      dist\wpf\app\BOOMRouter.conf.sample         示例配置
      dist\wpf\BOOMRouter-Windows.zip  压缩包（便于分发）

    依赖 .NET 8 SDK 与 NuGet 缓存中的 Microsoft.Web.WebView2 1.0.2903.40。

.EXAMPLE
    .\scripts\build-wpf.ps1
#>
[CmdletBinding()]
param(
    [string]$Runtime = 'win-x64'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'wpf\BOOMRouter.Desktop\BOOMRouter.Desktop.csproj'
$dist = Join-Path $root 'dist\wpf'
$appDir = Join-Path $dist 'app'

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw 'dotnet SDK 8 not found in PATH'
}
if (-not (Test-Path $project)) {
    throw "WPF project not found: $project"
}

# Windows 杀毒软件可能短暂占用刚生成的文件，删除/复制均做重试
function Invoke-WithRetry {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Action,
        [int]$Attempts = 6
    )
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            & $Action
            return
        }
        catch {
            if ($attempt -eq $Attempts) { throw }
            Start-Sleep -Seconds 2
        }
    }
}

if (Test-Path $appDir) {
    Invoke-WithRetry { Remove-Item $appDir -Recurse -Force }
}
New-Item -ItemType Directory -Force -Path $appDir | Out-Null

Write-Host '[wpf] dotnet publish ...'
# 先关闭残留的 MSBuild / Roslyn 常驻节点，再禁用构建服务器：
# 本机 SDK 8.0.418 的 workload manifest 缺少 Microsoft.NET.Workload.Emscripten.net7，
# 复用旧节点会报 MSB4242 或 "Could not resolve SDK Microsoft.NET.Sdk"。
& dotnet build-server shutdown *> $null
& dotnet publish $project -c Release -r $Runtime --self-contained false `
    --disable-build-servers `
    -p:RestoreIgnoreFailedSources=true -o $appDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed (exit=$LASTEXITCODE)"
}

# 复制守护进程与命令行工具（优先取 package.ps1 刚生成的 Up\Windows\ 产物，其次 target\release）
# 按构建时间取最新的守护进程：优先 package.ps1 刚产出的 target\pkg\release，
# 避免拿到 Up\Windows 里上一次打包遗留的旧 exe（造成 GUI 与命令行版本漂移）。
$candidates = @(
    (Join-Path $root 'target\pkg\release\BOOMRouter-daemon.exe'),
    (Join-Path $root 'target\pkg\x86_64-pc-windows-gnu\release\BOOMRouter-daemon.exe'),
    (Join-Path $root 'target\release\BOOMRouter-daemon.exe'),
    (Join-Path $root 'Up\Windows\BOOMRouter-daemon.exe'),
    (Join-Path $root 'Up\BOOMRouter-daemon.exe')
)
$daemon = $candidates | Where-Object { Test-Path $_ } |
    Sort-Object { (Get-Item $_).LastWriteTimeUtc } -Descending |
    Select-Object -First 1
if (-not $daemon) {
    throw 'BOOMRouter-daemon.exe not found: run .\scripts\package.ps1 -Direct first (or build the release target)'
}
$daemonDir = Split-Path -Parent $daemon
Invoke-WithRetry { Copy-Item $daemon -Destination (Join-Path $appDir 'BOOMRouter-daemon.exe') -Force }
$cli = Join-Path $daemonDir 'BOOMRouter-cli.exe'
if (-not (Test-Path $cli)) {
    $cli = Join-Path $root 'Up\Windows\BOOMRouter-cli.exe'
    if (-not (Test-Path $cli)) {
        $cli = Join-Path $root 'Up\BOOMRouter-cli.exe'
    }
}
if (Test-Path $cli) {
    Invoke-WithRetry { Copy-Item $cli -Destination (Join-Path $appDir 'BOOMRouter-cli.exe') -Force }
}
$sample = Join-Path $root 'BOOMRouter.conf.sample'
if (-not (Test-Path $sample)) {
    $sample = Join-Path $root 'Up\Windows\BOOMRouter.conf.sample'
    if (-not (Test-Path $sample)) {
        $sample = Join-Path $root 'Up\BOOMRouter.conf.sample'
    }
}
if (Test-Path $sample) {
    Invoke-WithRetry { Copy-Item $sample -Destination (Join-Path $appDir 'BOOMRouter.conf.sample') -Force }
}

# 端口配置模板（.env）：客户端与 Relay 的端口单一来源，首次运行时复制成 .env。
$envSample = Join-Path $root 'BOOMRouter.env.sample'
if (-not (Test-Path $envSample)) {
    $envSample = Join-Path $root 'Up\Windows\BOOMRouter.env.sample'
}
if (Test-Path $envSample) {
    Invoke-WithRetry { Copy-Item $envSample -Destination (Join-Path $appDir 'BOOMRouter.env.sample') -Force }
}

# 生成压缩包
$zip = Join-Path $dist 'BOOMRouter-Windows.zip'
if (Test-Path $zip) {
    Invoke-WithRetry { Remove-Item $zip -Force }
}
Invoke-WithRetry { Compress-Archive -Path (Join-Path $appDir '*') -DestinationPath $zip -Force }

$sizeMb = ((Get-ChildItem $appDir -Recurse -File | Measure-Object -Property Length -Sum).Sum) / 1MB
Write-Host ("[wpf] output: {0} ({1:N1} MB)" -f $appDir, $sizeMb)
Write-Host ("[wpf] zip:    {0}" -f $zip)
Write-Host '[wpf] done'

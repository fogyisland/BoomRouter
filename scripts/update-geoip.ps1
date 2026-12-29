<#
.SYNOPSIS
    更新内置的中国地址段表（IPv4 + IPv6）。

.DESCRIPTION
    IPv4：合并多个公开来源后去重（17mon / Loyalsoldier / gaoyifan-china-operator-ip），
          写回 crates/br-core/src/geoip/china-ipv4.txt。
    IPv6：从 APNIC delegated 统计表提取 CN 的 IPv6 段（apnic|CN|ipv6|<起始>|<前缀长度>），
          写回 crates/br-core/src/geoip/china-ipv6.txt。

    改完内置表后需要重新编译（scripts/package.ps1 -Direct）才能生效；
    如果只想**立即生效而不重新编译**，用 -RuntimeDir：
    合并结果会额外写到 %APPDATA%\BOOMRouter\geoip\china.txt，
    再在 BOOMRouter.conf 里加一行 `geoip_file <该路径>`，重启守护进程即可。

.PARAMETER RuntimeDir
    同时把合并结果写到运行时目录（供 `geoip_file` 直接加载）。

.PARAMETER SkipIpv4
    跳过 IPv4 更新（只更新 IPv6）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/update-geoip.ps1
    powershell -ExecutionPolicy Bypass -File scripts/update-geoip.ps1 -RuntimeDir
#>
param(
    [switch]$RuntimeDir,
    [switch]$SkipIpv4
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$geoipDir = Join-Path $root 'crates\br-core\src\geoip'
$ipv4Out = Join-Path $geoipDir 'china-ipv4.txt'
$ipv6Out = Join-Path $geoipDir 'china-ipv6.txt'

$ipv4Sources = @(
    'https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt',
    'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt',
    'https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt'
)

function Get-RemoteText {
    param([string]$Uri)
    Write-Host "  下载 $Uri"
    $response = Invoke-WebRequest -Uri $Uri -TimeoutSec 120 -UseBasicParsing
    return (ConvertTo-Text $response.Content)
}

# PowerShell 在 Content-Type 不是文本时会把正文返回成 byte[]，
# 直接按字符串切分会把每个字节当成一行 —— 这里统一解码成 UTF-8 文本。
# 写文本文件（不带 BOM）：PowerShell 5.1 的 Set-Content -Encoding utf8 会写 BOM，
# 而内核的 geoip 解析器按行读 CIDR —— 带 BOM 的首行会让整张表解析失败。
function Write-TextFile {
    param(
        [string]$Path,
        [string[]]$Lines
    )
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($Path, $Lines, $encoding)
}

function ConvertTo-Text {
    param($Content)
    if ($Content -is [byte[]]) {
        return [System.Text.Encoding]::UTF8.GetString($Content)
    }
    return [string]$Content
}

function Get-ApnicChinaIpv6 {
    $uri = 'https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest'
    Write-Host "  下载 $uri"
    $response = Invoke-WebRequest -Uri $uri -TimeoutSec 180 -UseBasicParsing
    $text = ConvertTo-Text $response.Content
    $ranges = foreach ($line in ($text -split "`r?`n")) {
        if ($line -match '^apnic\|CN\|ipv6\|') {
            $parts = $line -split '\|'
            "$($parts[3].Trim())/$($parts[4].Trim())"
        }
    }
    return @($ranges | Where-Object { $_ -match '^[0-9a-fA-F:]+::?/\d{1,3}$' } | Sort-Object -Unique)
}

# ── IPv4 ────────────────────────────────────────────────────────────────
$ipv4 = New-Object System.Collections.Generic.List[string]
if (-not $SkipIpv4) {
    Write-Host '[1/2] 合并 IPv4 来源…'
    foreach ($source in $ipv4Sources) {
        try {
            $text = Get-RemoteText -Uri $source
            foreach ($line in ($text -split "`r?`n")) {
                $value = $line.Trim()
                if ($value -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') {
                    $ipv4.Add($value)
                }
            }
        } catch {
            Write-Warning "来源不可用，跳过：$source ($($_.Exception.Message))"
        }
    }
    if ($ipv4.Count -eq 0) {
        throw 'IPv4：所有来源都不可用，未改动内置表。'
    }
    $ipv4Sorted = @($ipv4 | Sort-Object -Unique)
    $header = @(
        '# 中国 IPv4 地址段（每行一条 CIDR）。',
        '# 数据来源：17mon / Loyalsoldier / gaoyifan-china-operator-ip 合并去重。',
        '# 由 scripts/update-geoip.ps1 生成。',
        ''
    )
    Write-TextFile -Path $ipv4Out -Lines ($header + $ipv4Sorted)
    Write-Host "  → $ipv4Out：$($ipv4Sorted.Count) 段"
}

# ── IPv6 ────────────────────────────────────────────────────────────────
Write-Host '[2/2] 提取 APNIC 的 CN IPv6 段…'
try {
    $ipv6 = Get-ApnicChinaIpv6
    if ($ipv6.Count -eq 0) {
        throw '未提取到任何 IPv6 段。'
    }
    $header = @(
        '# 中国 IPv6 地址段（每行一条 CIDR）。',
        '# 数据来源：APNIC delegated 统计表，由 scripts/update-geoip.ps1 自动提取生成。',
        ''
    )
    Write-TextFile -Path $ipv6Out -Lines ($header + $ipv6)
    Write-Host "  → $ipv6Out：$($ipv6.Count) 段"
} catch {
    Write-Warning "IPv6 更新失败，内置表未改动：$($_.Exception.Message)"
}

# ── 运行时目录（免重新编译） ───────────────────────────────────────────
if ($RuntimeDir) {
    $target = Join-Path $env:APPDATA 'BOOMRouter\geoip'
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    $merged = New-Object System.Collections.Generic.List[string]
    foreach ($file in @($ipv4Out, $ipv6Out)) {
        if (Test-Path $file) {
            foreach ($line in (Get-Content $file)) {
                $value = $line.Trim()
                if ($value -and -not $value.StartsWith('#')) {
                    $merged.Add($value)
                }
            }
        }
    }
    $out = Join-Path $target 'china.txt'
    Write-TextFile -Path $out -Lines @($merged | Sort-Object -Unique)
    Write-Host "运行时数据：$out（$($merged.Count) 段）"
    Write-Host '在 BOOMRouter.conf 里加一行即可生效（重启守护进程）：'
    Write-Host "  geoip_file $out"
}

Write-Host '完成。若更新了内置表，请重新打包：powershell -ExecutionPolicy Bypass -File scripts/package.ps1 -Direct'

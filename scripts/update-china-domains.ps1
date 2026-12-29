<#
.SYNOPSIS
    更新内置的中国域名库（geosite:cn）。

.DESCRIPTION
    从社区维护的中国域名表（felixonmars/dnsmasq-china-list 的
    accelerated-domains.china.conf）提取域名后缀，清洗后写回
    crates/br-core/src/geoip/china-domains.txt。

    清洗规则：
      - 小写化、去重；
      - 去掉被父级条目覆盖的子域（如 a.b.qq.com 已有 qq.com，后缀匹配会命中）；
      - 只保留 ASCII 域名（punycode 已覆盖中文域名）；
      - 丢弃通用顶级域整条收录（top / wang 等，否则所有 *.top 都被判成国内），
        保留 cn 与中文 IDN 顶级域（公司 / 中国 / 网络）。

    改完内置库后需要重新编译（scripts/package.ps1 -Direct）才能生效。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/update-china-domains.ps1
#>
param(
    [string]$Source = 'https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$outPath = Join-Path $root 'crates\br-core\src\geoip\china-domains.txt'

# 允许整条收录的顶级域：.cn 与中文 IDN 顶级域（公司 / 中国 / 网络）。
$allowedSingleLabel = @('cn', 'xn--55qx5d', 'xn--fiqs8s', 'xn--io0a7i')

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

Write-Host "下载 $Source"
$response = Invoke-WebRequest -Uri $Source -TimeoutSec 180 -UseBasicParsing
$text = ConvertTo-Text $response.Content

# ── 提取（server=/domain/114.114.114.114） ──────────────────────────────
$set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
$rawCount = 0
foreach ($line in ($text -split "`r?`n")) {
    $value = $line.Trim()
    if ($value -notmatch '^server=/([^/]+)/') {
        continue
    }
    $domain = $Matches[1].Trim().TrimEnd('.').ToLowerInvariant()
    if (-not $domain) {
        continue
    }
    $rawCount++
    [void]$set.Add($domain)
}
if ($set.Count -eq 0) {
    throw '未提取到任何域名，内置库未改动。'
}
Write-Host "  原始条目：$rawCount，去重后：$($set.Count)"

# ── 清洗 ────────────────────────────────────────────────────────────────
$domainPattern = '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
$kept = New-Object 'System.Collections.Generic.List[string]'
foreach ($domain in $set) {
    if ($domain.Contains('.')) {
        if ($domain -notmatch $domainPattern) {
            continue
        }
        # 子域已被父级条目覆盖 → 跳过（后缀匹配会命中父级）。
        $covered = $false
        $index = $domain.IndexOf('.')
        while ($index -ge 0) {
            $parent = $domain.Substring($index + 1)
            if ($set.Contains($parent)) {
                $covered = $true
                break
            }
            $index = $domain.IndexOf('.', $index + 1)
        }
        if ($covered) {
            continue
        }
    } else {
        # 单标签条目只保留 cn 与中文 IDN 顶级域；top / wang 这类通用顶级域丢弃。
        if (-not $allowedSingleLabel.Contains($domain)) {
            continue
        }
    }
    $kept.Add($domain)
}

$kept.Sort([System.StringComparer]::Ordinal)
if ($kept.Count -eq 0) {
    throw '清洗后为空，内置库未改动。'
}

$header = @(
    '# China domain suffixes (suffix-matched, one per line).',
    '# Source: felixonmars/dnsmasq-china-list accelerated-domains.china.conf',
    '# Cleaned: lowercase, deduped, subdomains of listed parents removed,',
    '# generic single-label TLDs (top / wang) dropped; cn and Chinese IDN TLDs kept.',
    '# Update with scripts/update-china-domains.ps1.',
    ''
)
Write-TextFile -Path $outPath -Lines ($header + $kept)
Write-Host "  → $outPath：$($kept.Count) 条"
Write-Host '完成。若更新了内置库，请重新打包：powershell -ExecutionPolicy Bypass -File scripts/package.ps1 -Direct'

<#
.SYNOPSIS
    用 scp / ssh 把新的路由器版本发布到小米路由器（BE6500 Pro / BE6500）。

.DESCRIPTION
    流程（全部走系统自带的 OpenSSH，不依赖 PuTTY）：
      1. scp 把 Up\Linux\boomingrouter-<model>.tar.gz 传到路由器 /tmp（内存盘，不占闪存）；
      2. ssh 解压并执行 install.sh（保留已有配置、原子替换二进制、重启守护进程）；
      3. ssh 校验守护进程状态并打印日志末尾。

    注意事项：
      * 默认走**传统 SCP 协议**（scp -O）。OpenSSH 9+ 默认用 SFTP，而小米原厂固件里的
        dropbear 往往没开 SFTP 子系统，不加 -O 会在传输阶段直接失败；需要 SFTP 时加 -UseSftp。
      * 若路由器上根本没有 `scp` 命令（busybox 精简固件），脚本会自动退回
        「ssh + tar 流式传输」：`tar -xzf -` 直接从 ssh 标准输入解包，不落临时文件。
      * **严格校验主机密钥**（沿用 %USERPROFILE%\.ssh\known_hosts）。小米路由器的 /etc 是
        ramfs，重启后会换一把新的主机密钥，此时 ssh 会报 REMOTE HOST IDENTIFICATION HAS
        CHANGED。确认是自己的路由器后，先删掉旧指纹再重连：
            ssh-keygen -R 192.168.31.1
      * 不接收明文密码：密码由 ssh / scp 在终端里交互输入，或事先配好公钥登录。

.EXAMPLE
    # BE6500 Pro（aarch64，/data/other，SSH 22 端口）
    .\scripts\deploy-router.ps1

.EXAMPLE
    # BE6500（armv7，/data，SSH 2222 端口 + ssh-rsa）
    .\scripts\deploy-router.ps1 -Model be6500
#>
[CmdletBinding()]
param(
    [ValidateSet('be6500pro', 'be6500')]
    [string]$Model = 'be6500pro',

    [string]$Router = '192.168.31.1',

    [string]$User = 'root',

    [int]$Port = 0,

    [string]$Tarball = '',

    [switch]$UseSftp,

    [switch]$SkipVerify
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# 机型 -> 默认端口 / 远端目录 / 状态命令
$devices = @{
    'be6500pro' = @{
        Port = 22
        Base = '/data/other/boomingrouter'
        Status = 'sh /data/other/boomingrouter/start.sh status'
        Log = '/tmp/boomingrouter/daemon.log'
        Bundle = 'boomingrouter-be6500pro'
    }
    'be6500' = @{
        Port = 2222
        Base = '/data/boomingrouter'
        Status = 'sh /data/boomingrouter/br status'
        Log = '/data/boomingrouter/log/daemon.log'
        Bundle = 'boomingrouter-be6500'
    }
}
$device = $devices[$Model]
if ($Port -le 0) { $Port = $device.Port }

if (-not $Tarball) {
    $Tarball = Join-Path $root "Up\Linux\boomingrouter-$Model.tar.gz"
}
if (-not (Test-Path $Tarball)) {
    throw "部署包不存在：$Tarball（先在本地跑 scripts\package.ps1 生成 Up\）"
}

$scpCommand = Get-Command scp -ErrorAction SilentlyContinue
$sshCommand = Get-Command ssh -ErrorAction SilentlyContinue
if (-not $sshCommand) {
    throw '未找到 ssh：请安装 Windows 自带的 OpenSSH 客户端（设置 → 应用 → 可选功能）。'
}
$scp = if ($scpCommand) { $scpCommand.Source } else { '' }
$ssh = $sshCommand.Source

# ssh / scp 的公共选项。
# 小米原厂固件里的 dropbear 只提供 ssh-rsa 主机密钥（BE6500 Pro 与 BE6500 都是），
# 而 OpenSSH 8.8+ 默认不再启用它 —— 不显式打开就会报
# "no matching host key type found. Their offer: ssh-rsa"。
#
# 注意这里必须写**精确列表** `HostKeyAlgorithms=ssh-rsa`，不能用 `+ssh-rsa`（追加到默认列表）：
# 实测这个 dropbear 在客户端同时 advertise rsa-sha2-* 时会在 KEX 阶段直接断开
# （"Connection closed by ... port 22"），只有把列表收窄成 ssh-rsa 才能协商成功。
$sshOptions = @(
    '-o', 'ConnectTimeout=8',
    '-o', 'HostKeyAlgorithms=ssh-rsa',
    '-o', 'PubkeyAcceptedAlgorithms=+ssh-rsa'
)

# 传统 SCP 协议（-O）：老 dropbear 没有 SFTP 子系统，默认的 SFTP 模式会失败。
$scpProtocol = @()
if (-not $UseSftp) { $scpProtocol += '-O' }

$target = "$User@$Router"
$bundle = $device.Bundle
$remoteTar = "/tmp/$(Split-Path -Leaf $Tarball)"
$tarballBytes = (Get-Item $Tarball).Length

Write-Host "[deploy] 机型    : $Model"
Write-Host "[deploy] 目标    : $target (端口 $Port)"
Write-Host "[deploy] 部署包  : $Tarball ($tarballBytes 字节)"
Write-Host "[deploy] 远端目录: $($device.Base)"
Write-Host ''

# ---------- 1. 上传 ----------
$uploaded = $false
if ($scp) {
    Write-Host '[deploy] 1/3 上传部署包到 /tmp（scp）...'
    & $scp @scpProtocol @sshOptions -P $Port $Tarball "${target}:${remoteTar}"
    if ($LASTEXITCODE -eq 0) {
        $uploaded = $true
    } else {
        Write-Warning "[deploy] scp 失败（exit=$LASTEXITCODE），改用 ssh + tar 流式传输重试"
    }
} else {
    Write-Warning '[deploy] 未找到 scp，改用 ssh + tar 流式传输'
}

if (-not $uploaded) {
    # 路由器上没有 scp 命令（busybox 精简固件）时的兜底：
    # 把压缩包从本机流进 ssh 的标准输入，在路由器上边收边解包（不落 /tmp 临时文件）。
    # 注意：ssh 的密码提示走控制台（CONIN$），不占 stdin，所以在交互式 PowerShell 里仍然能输密码。
    Write-Host '[deploy] 1/3 上传部署包到 /tmp（ssh + tar 流式）...'
    $remote = "rm -rf /tmp/$bundle && tar -xzf - -C /tmp"
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $ssh
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.Arguments = ((@($sshOptions) + @('-p', "$Port", $target, "`"$remote`"")) -join ' ')
    $process = [System.Diagnostics.Process]::Start($startInfo)
    # 先开始异步读取 stdout / stderr：否则在写 stdin 的过程中若输出缓冲写满，双方会互相等待死锁。
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $input = [System.IO.File]::OpenRead($Tarball)
    $copyError = $null
    try {
        $input.CopyTo($process.StandardInput.BaseStream)
    } catch {
        # 管道被对端提前关闭（ssh 认证失败 / 协商失败）时，这里会抛 IOException；
        # 真正的原因在 stderr 里，下面统一报告，不再把异常直接抛给用户。
        $copyError = $_.Exception.Message
    } finally {
        $input.Dispose()
        try { $process.StandardInput.Close() } catch { }
    }
    $process.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    if ($stdout) { Write-Host $stdout.TrimEnd() }
    if ($stderr) { Write-Host $stderr.TrimEnd() }
    if ($process.ExitCode -ne 0 -or $copyError) {
        $detail = if ($stderr) { $stderr.Trim() } elseif ($copyError) { $copyError } else { "exit=$($process.ExitCode)" }
        throw "上传失败：$detail`n若提示主机密钥变化（REMOTE HOST IDENTIFICATION HAS CHANGED），先执行 ssh-keygen -R $Router 删掉旧指纹再重试。"
    }
}

# ---------- 2. 解压并安装 ----------
Write-Host '[deploy] 2/3 安装（install.sh 会保留已有配置）...'
if ($uploaded) {
    $install = "cd /tmp && rm -rf $bundle && tar -xzf $remoteTar && cd $bundle && sh install.sh"
} else {
    # 流式传输时已经解包到 /tmp/$bundle。
    $install = "cd /tmp/$bundle && sh install.sh"
}
& $ssh @sshOptions -p $Port $target $install
if ($LASTEXITCODE -ne 0) {
    throw "install.sh 执行失败（exit=$LASTEXITCODE）。可登录路由器查看日志：$($device.Log)"
}

if ($SkipVerify) {
    Write-Host '[deploy] 已跳过校验（-SkipVerify）'
    return
}

# ---------- 3. 校验 ----------
Write-Host ''
Write-Host '[deploy] 3/3 校验运行状态 ...'
$verify = "$($device.Status); echo '--- daemon.log 末尾 ---'; tail -n 15 $($device.Log) 2>/dev/null || true"
& $ssh @sshOptions -p $Port $target $verify
if ($LASTEXITCODE -ne 0) {
    throw "状态校验失败（exit=$LASTEXITCODE）：请登录路由器查看 $($device.Log)"
}

Write-Host ''
Write-Host "[deploy] 完成。Web 面板：http://$Router:49090/ui（含 api_token，见路由器上的 BOOMRouter.conf）"

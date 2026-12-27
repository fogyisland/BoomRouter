using System.Diagnostics;
using System.IO;
using System.Text;

namespace BOOMRouter.Desktop.Services;

/// <summary>管理 BOOMRouter-daemon.exe 子进程：定位二进制、准备配置、启动、监控与停止。</summary>
public sealed class DaemonManager : IDisposable
{
    private const string FallbackConfig = """
        # BOOMRouter 配置（由桌面端首次启动生成）
        listen 127.0.0.1:10808
        api 127.0.0.1:9090
        default proxy
        strategy manual
        history_days 7
        probe_target www.gstatic.com:80
        probe_interval 60
        probe_timeout 8
        # tray on
        # tun on
        # node vless://uuid@host:443?encryption=none&security=tls&sni=example.com&type=tcp#示例节点
        # rule domain:example.com direct
        """;

    private readonly ApiClient _api;
    private readonly object _logLock = new();
    private readonly Queue<string> _recentLines = new();
    private Process? _process;
    private bool _isStopping;

    public DaemonManager(ApiClient api)
    {
        _api = api;
        AppDirectory = ResolveAppDirectory();
        DaemonPath = ResolveDaemonPath(AppDirectory);
        DataDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "BOOMRouter");
        ConfigPath = Path.Combine(DataDirectory, "BOOMRouter.conf");
        EnvPath = Path.Combine(DataDirectory, ".env");
        LogPath = Path.Combine(DataDirectory, "daemon.log");
    }

    /// <summary>程序所在目录（BOOMRouter-daemon.exe 与配置模板所在位置）。</summary>
    public string AppDirectory { get; }

    /// <summary>BOOMRouter-daemon.exe 的完整路径。</summary>
    public string DaemonPath { get; }

    /// <summary>用户数据目录（配置与日志）。</summary>
    public string DataDirectory { get; }

    /// <summary>当前配置文件路径。</summary>
    public string ConfigPath { get; }

    /// <summary>端口配置文件路径（.env，优先级高于 BOOMRouter.conf）。</summary>
    public string EnvPath { get; }

    /// <summary>.env 模板内容（首次运行时写入，供用户改端口）。</summary>
    private const string EnvTemplate = @"# BOOMRouter 端口配置（与 BOOMRouter.conf 同目录；本文件优先级高于 BOOMRouter.conf）
# 改这里即可让守护进程与桌面端一起换端口（改完需重启客户端）。
# BR_API=127.0.0.1:19091        # 控制接口完整地址
# BR_API_PORT=19091             # 只改控制接口端口（host 沿用 BOOMRouter.conf）
# BR_LISTEN=127.0.0.1:10810     # 代理入站完整地址
# BR_LISTEN_PORT=10810          # 只改代理入站端口
# BR_API_TOKEN=                  # 控制接口令牌（覆盖 BOOMRouter.conf 的 api_token）
";

    /// <summary>守护进程日志文件路径。</summary>
    public string LogPath { get; }

    /// <summary>守护进程当前是否在运行。</summary>
    public bool IsRunning { get; private set; }

    /// <summary>最近一次启动失败的原因。</summary>
    public string LastError { get; private set; } = "";

    /// <summary>运行状态变化（true=运行中，false=已停止）。</summary>
    public event EventHandler<bool>? StateChanged;

    /// <summary>确认数据目录与配置文件存在；返回配置文件是否可用。</summary>
    public bool EnsureConfig()
    {
        try
        {
            Directory.CreateDirectory(DataDirectory);
            EnsureEnvFile();
            MigrateLegacyConfig();
            if (File.Exists(ConfigPath))
            {
                return true;
            }
            var samplePath = Path.Combine(AppDirectory, "BOOMRouter.conf.sample");
            if (File.Exists(samplePath))
            {
                File.Copy(samplePath, ConfigPath);
            }
            else
            {
                File.WriteAllText(ConfigPath, FallbackConfig, new UTF8Encoding(false));
            }
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            LastError = $"无法准备配置文件：{error.Message}";
            return false;
        }
    }

    /// <summary>从配置文件读取某个单值指令（如 `api` / `listen`），缺失时返回 null。</summary>
    public string? ReadConfigValue(string key)
    {
        try
        {
            if (!File.Exists(ConfigPath))
            {
                return null;
            }
            foreach (var rawLine in File.ReadLines(ConfigPath))
            {
                var line = rawLine.Trim();
                if (line.StartsWith('#'))
                {
                    continue;
                }
                var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2 && parts[0].Equals(key, StringComparison.OrdinalIgnoreCase))
                {
                    return parts[1].Trim();
                }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            AppendLog($"读取配置失败：{error.Message}");
        }
        return null;
    }

    /// <summary>控制接口地址（.env 优先，其次配置 `api` 指令，缺省 127.0.0.1:9090）。</summary>
    public string ApiAddress
    {
        get
        {
            var fromEnv = ReadEnvValue("BR_API");
            if (!string.IsNullOrWhiteSpace(fromEnv))
            {
                return fromEnv.Trim();
            }
            var baseAddress = ReadConfigValue("api") ?? "127.0.0.1:9090";
            var port = ReadEnvValue("BR_API_PORT");
            if (!string.IsNullOrWhiteSpace(port))
            {
                var index = baseAddress.LastIndexOf(':');
                if (index > 0)
                {
                    return baseAddress[..index] + ":" + port.Trim();
                }
            }
            return baseAddress;
        }
    }

    /// <summary>确保 .env 存在（端口的唯一来源；写入带注释的模板）。</summary>
    private void EnsureEnvFile()
    {
        try
        {
            if (File.Exists(EnvPath))
            {
                return;
            }
            var samplePath = Path.Combine(AppDirectory, "BOOMRouter.env.sample");
            if (File.Exists(samplePath))
            {
                File.Copy(samplePath, EnvPath);
                return;
            }
            File.WriteAllText(EnvPath, EnvTemplate, new UTF8Encoding(false));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            AppendLog($"准备 .env 失败：{error.Message}");
        }
    }

    /// <summary>把改名前的 br.conf 迁移到 BOOMRouter.conf（避免节点列表看起来「消失」）。</summary>
    private void MigrateLegacyConfig()
    {
        try
        {
            var legacyConfig = Path.Combine(DataDirectory, "br.conf");
            if (!File.Exists(ConfigPath) && File.Exists(legacyConfig))
            {
                File.Move(legacyConfig, ConfigPath);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            AppendLog($"迁移旧配置文件失败：{error.Message}");
        }
    }

    /// <summary>读取 .env 中的键值（缺失返回 null）。</summary>
    public string? ReadEnvValue(string key)
    {
        try
        {
            if (!File.Exists(EnvPath))
            {
                return null;
            }
            foreach (var rawLine in File.ReadLines(EnvPath))
            {
                var line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                {
                    continue;
                }
                if (line.StartsWith("export ", StringComparison.Ordinal))
                {
                    line = line.Substring("export ".Length).Trim();
                }
                var index = line.IndexOf('=');
                if (index <= 0)
                {
                    continue;
                }
                if (!line[..index].Trim().Equals(key, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                var value = line[(index + 1)..].Trim();
                if (value.Length >= 2 &&
                    ((value[0] == '"' && value[^1] == '"') || (value[0] == '\'' && value[^1] == '\'')))
                {
                    value = value[1..^1].Trim();
                }
                return value.Length == 0 ? null : value;
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            AppendLog($"读取 .env 失败：{error.Message}");
        }
        return null;
    }

    /// <summary>本地代理监听地址（配置 `listen` 指令，缺省 127.0.0.1:10808）。</summary>
    public string ListenAddress => ReadConfigValue("listen") ?? "127.0.0.1:10808";

    /// <summary>从配置文件读取 `api_token`（没有则返回空串）。</summary>
    public string ReadToken()
    {
        var fromEnv = ReadEnvValue("BR_API_TOKEN");
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            return fromEnv.Trim();
        }
        try
        {
            if (!File.Exists(ConfigPath))
            {
                return "";
            }
            foreach (var rawLine in File.ReadLines(ConfigPath))
            {
                var line = rawLine.Trim();
                if (line.StartsWith('#'))
                {
                    continue;
                }
                var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2 && parts[0].Equals("api_token", StringComparison.OrdinalIgnoreCase))
                {
                    return parts[1].Trim();
                }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            AppendLog($"读取配置失败：{error.Message}");
        }
        return "";
    }

    /// <summary>启动守护进程并等待控制接口就绪。</summary>
    public async Task<bool> StartAsync(CancellationToken cancellationToken = default)
    {
        if (IsRunning)
        {
            return true;
        }
        LastError = "";
        if (!EnsureConfig())
        {
            return false;
        }
        _api.SetBaseUrl(ApiAddress);
        _api.Token = ReadToken();
        if (!File.Exists(DaemonPath))
        {
            LastError = $"找不到 BOOMRouter-daemon.exe：{DaemonPath}";
            return false;
        }
        // 如果控制接口已有响应，说明已有实例在运行，直接接管
        if (await _api.IsAliveAsync(cancellationToken).ConfigureAwait(false))
        {
            SetRunning(true);
            return true;
        }

        ResetRecentLines();
        var startInfo = new ProcessStartInfo
        {
            FileName = DaemonPath,
            Arguments = $"--config \"{ConfigPath}\"",
            WorkingDirectory = AppDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        try
        {
            var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
            process.OutputDataReceived += (_, args) => OnProcessOutput(args.Data);
            process.ErrorDataReceived += (_, args) => OnProcessOutput(args.Data);
            process.Exited += OnProcessExited;
            _isStopping = false;
            if (!process.Start())
            {
                LastError = "无法启动 BOOMRouter-daemon.exe";
                process.Dispose();
                return false;
            }
            _process = process;
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            LastError = $"启动 BOOMRouter-daemon.exe 失败：{error.Message}";
            return false;
        }

        for (var attempt = 0; attempt < 40; attempt++)
        {
            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
            if (await _api.IsAliveAsync(cancellationToken).ConfigureAwait(false))
            {
                SetRunning(true);
                return true;
            }
            if (_process is null || _process.HasExited)
            {
                break;
            }
        }

        LastError = BuildFailureMessage();
        StopProcess();
        return false;
    }

    /// <summary>停止守护进程：先请求优雅退出，超时后结束进程树。</summary>
    public async Task StopAsync()
    {
        if (_process is null && !IsRunning)
        {
            return;
        }
        _isStopping = true;
        await _api.ShutdownAsync().ConfigureAwait(false);
        var process = _process;
        if (process is not null)
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // 超时后强制结束
            }
            catch (InvalidOperationException)
            {
                // 进程已退出
            }
        }
        StopProcess();
        SetRunning(false);
    }

    private void StopProcess()
    {
        var process = _process;
        _process = null;
        if (process is null)
        {
            return;
        }
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(3000);
            }
        }
        catch (Exception error) when (error is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            AppendLog($"结束进程失败：{error.Message}");
        }
        finally
        {
            process.Exited -= OnProcessExited;
            process.Dispose();
        }
    }

    private void OnProcessExited(object? sender, EventArgs e)
    {
        if (_isStopping)
        {
            return;
        }
        var exitCode = -1;
        try
        {
            if (sender is Process process)
            {
                exitCode = process.ExitCode;
            }
        }
        catch (InvalidOperationException)
        {
            // 进程对象已释放
        }
        _process = null;
        if (exitCode != 0 || string.IsNullOrEmpty(LastError))
        {
            LastError = BuildFailureMessage(exitCode);
        }
        SetRunning(false);
    }

    private void OnProcessOutput(string? line)
    {
        if (line is null)
        {
            return;
        }
        lock (_logLock)
        {
            _recentLines.Enqueue(line);
            while (_recentLines.Count > 20)
            {
                _recentLines.Dequeue();
            }
        }
        AppendLog(line);
    }

    private void AppendLog(string line)
    {
        try
        {
            var entry = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {line}{Environment.NewLine}";
            File.AppendAllText(LogPath, entry, new UTF8Encoding(false));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // 日志写入失败不应影响主流程，保留最近输出供界面提示
            Debug.WriteLine($"write daemon log failed: {error.Message}");
        }
    }

    private void ResetRecentLines()
    {
        lock (_logLock)
        {
            _recentLines.Clear();
        }
    }

    private string BuildFailureMessage(int exitCode = -1)
    {
        string detail;
        lock (_logLock)
        {
            detail = _recentLines.Count == 0
                ? ""
                : string.Join(" | ", _recentLines.TakeLast(3));
        }
        if (string.IsNullOrEmpty(detail))
        {
            return exitCode >= 0
                ? $"守护进程启动失败（退出码 {exitCode}），请检查 {LogPath}"
                : $"守护进程未在超时时间内就绪，请检查 {LogPath}";
        }
        return $"守护进程启动失败：{detail}";
    }

    private void SetRunning(bool running)
    {
        if (IsRunning == running)
        {
            return;
        }
        IsRunning = running;
        StateChanged?.Invoke(this, running);
    }

    private static string ResolveAppDirectory()
    {
        return AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
    }

    private static string ResolveDaemonPath(string appDirectory)
    {
        var direct = Path.Combine(appDirectory, "BOOMRouter-daemon.exe");
        if (File.Exists(direct))
        {
            return direct;
        }
        var nested = Path.Combine(appDirectory, "daemon", "BOOMRouter-daemon.exe");
        if (File.Exists(nested))
        {
            return nested;
        }
        return direct;
    }

    public void Dispose()
    {
        StopProcess();
    }
}

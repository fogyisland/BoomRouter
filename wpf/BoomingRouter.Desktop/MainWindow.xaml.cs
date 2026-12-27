using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using BoomingRouter.Desktop.Services;
using Microsoft.Web.WebView2.Core;

namespace BoomingRouter.Desktop;

/// <summary>主窗口：状态与节点侧栏 + 内嵌 WebView2 控制面板 + 托盘图标。</summary>
public partial class MainWindow : Window
{
    private readonly ApiClient _api = new("http://127.0.0.1:9090");
    private readonly DaemonManager _daemon;
    private readonly DispatcherTimer _ticker = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly string _webViewDataFolder;

    private System.Windows.Forms.NotifyIcon? _tray;
    private bool _webViewReady;
    private bool _webViewFailed;
    private bool _panelLoaded;
    private bool _busy;
    private bool _refreshing;
    private bool _exiting;
    private bool _balloonShown;
    private bool _trayFallbackNotified;
    private string _trayError = "";
    private bool _suppressNodeSelection;
    private int _tickCount;
    private string _currentStrategy = "manual";
    private string _nodeSignature = "";
    private string _lastPanelUrl = "";

    public MainWindow()
    {
        InitializeComponent();
        _daemon = new DaemonManager(_api);
        _webViewDataFolder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BoomingRouter", "WebView2");
        _api.SetBaseUrl(_daemon.ApiAddress);
        _api.Token = _daemon.ReadToken();
        ConfigPathText.Text = _daemon.ConfigPath;
        ConfigPathText.ToolTip = _daemon.ConfigPath;
        UpdateFooterAddresses();
        _daemon.StateChanged += OnDaemonStateChanged;
        _ticker.Tick += OnTick;
        Loaded += OnWindowLoaded;
        Closing += OnWindowClosing;
        Closed += OnWindowClosed;
        InitializeTray();
        UpdateRunningUi(false);
    }

    /// <summary>底部状态栏显示配置中的实际监听 / 控制接口地址。</summary>
    private void UpdateFooterAddresses()
    {
        FooterText.Text = $"本地混合代理 {_daemon.ListenAddress} · 控制接口 {_daemon.ApiAddress}";
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        _ticker.Start();
        await InitializeWebViewAsync();
        _api.SetBaseUrl(_daemon.ApiAddress);
        UpdateFooterAddresses();
        try
        {
            // 如果已有守护进程在运行（例如上次未退出），自动接管
            if (await _api.IsAliveAsync())
            {
                UpdateRunningUi(true);
                await RefreshDataAsync(true);
            }
        }
        catch (Exception error) when (error is HttpRequestException or InvalidOperationException)
        {
            DetailText.Text = $"连接控制接口失败：{error.Message}";
        }
    }

    private async Task InitializeWebViewAsync()
    {
        try
        {
            Directory.CreateDirectory(_webViewDataFolder);
            var environment = await CoreWebView2Environment.CreateAsync(null, _webViewDataFolder);
            await PanelView.EnsureCoreWebView2Async(environment);
            if (PanelView.CoreWebView2 is not null)
            {
                PanelView.CoreWebView2.Settings.IsStatusBarEnabled = false;
                PanelView.CoreWebView2.Settings.AreDevToolsEnabled = false;
                PanelView.CoreWebView2.Settings.IsZoomControlEnabled = false;
                _webViewReady = true;
            }
        }
        catch (Exception error) when (error is WebView2RuntimeNotFoundException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            _webViewFailed = true;
            DetailText.Text = $"内嵌面板不可用（{error.Message}），可用「在浏览器中打开」查看。";
        }
    }

    private void OnDaemonStateChanged(object? sender, bool running)
    {
        Dispatcher.BeginInvoke(new Action(() =>
        {
            UpdateRunningUi(running);
            if (running)
            {
                _ = RefreshDataAsync(true);
            }
        }));
    }

    private void UpdateRunningUi(bool running)
    {
        var success = (System.Windows.Media.Brush)FindResource("SuccessBrush");
        var muted = (System.Windows.Media.Brush)FindResource("MutedBrush");
        StatusDot.Fill = running ? success : muted;
        StatusText.Text = running ? "运行中" : "已停止";
        StartStopButton.Content = running ? "停止代理" : "启用代理";
        RestartButton.IsEnabled = running && !_busy;
        if (running)
        {
            DetailText.Text = "正在读取运行状态…";
            EnsurePanelLoaded();
        }
        else
        {
            DetailText.Text = string.IsNullOrEmpty(_daemon.LastError)
                ? "默认未启用代理，点击「启用代理」开始运行"
                : _daemon.LastError;
            UpRateText.Text = "—";
            DownRateText.Text = "—";
            UpTotalText.Text = "—";
            DownTotalText.Text = "—";
            ConnectionsText.Text = "—";
            UptimeText.Text = "未运行";
            NodeList.ItemsSource = null;
            NodeEmptyText.Visibility = Visibility.Visible;
            NodeEmptyText.Text = "尚未加载节点";
            _nodeSignature = "";
            HidePanel();
        }
        if (_tray is not null)
        {
            _tray.Text = running ? "BoomingRouter（运行中）" : "BoomingRouter（已停止）";
        }
        ProbeButton.IsEnabled = running;
        SubButton.IsEnabled = running;
    }

    private void EnsurePanelLoaded()
    {
        if (_webViewReady && !_panelLoaded && PanelView.CoreWebView2 is not null)
        {
            _lastPanelUrl = _api.PanelUrl;
            PanelView.Source = new Uri(_lastPanelUrl);
            PanelView.Visibility = Visibility.Visible;
            Placeholder.Visibility = Visibility.Collapsed;
            _panelLoaded = true;
        }
        else if (_webViewFailed)
        {
            Placeholder.Visibility = Visibility.Visible;
        }
    }

    private void HidePanel()
    {
        _panelLoaded = false;
        PanelView.Visibility = Visibility.Collapsed;
        Placeholder.Visibility = Visibility.Visible;
        try
        {
            PanelView.CoreWebView2?.Navigate("about:blank");
        }
        catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            Debug.WriteLine($"navigate blank failed: {error.Message}");
        }
    }

    private async void OnTick(object? sender, EventArgs e)
    {
        if (!_daemon.IsRunning || _busy || _refreshing)
        {
            return;
        }
        _tickCount++;
        await RefreshDataAsync(_tickCount % 5 == 0);
    }

    private async Task RefreshDataAsync(bool includeNodes)
    {
        if (_refreshing)
        {
            return;
        }
        _refreshing = true;
        try
        {
            var status = await _api.GetStatusAsync();
            var stats = await _api.GetStatsAsync();
            if (status is null || stats is null)
            {
                return;
            }
            DetailText.Text = $"已就绪 · {status.Listen} · {status.Rules} 条规则 · 默认 {status.Default}";
            UptimeText.Text = $"运行 {Formatters.FormatUptime(status.UptimeSecs)} · 节点 {status.Effective ?? "无"}";
            UpRateText.Text = Formatters.FormatRate(stats.UpRate);
            DownRateText.Text = Formatters.FormatRate(stats.DownRate);
            UpTotalText.Text = Formatters.FormatBytes(stats.Up);
            DownTotalText.Text = Formatters.FormatBytes(stats.Down);
            ConnectionsText.Text = $"{stats.ConnsActive} / {stats.ConnsTotal}";
            _currentStrategy = status.Strategy;
            StrategyButton.Content = $"策略：{(_currentStrategy == "auto" ? "自动" : "手动")}";
            if (includeNodes)
            {
                var nodes = await _api.GetNodesAsync();
                if (nodes is not null)
                {
                    ApplyNodes(nodes);
                }
            }
        }
        catch (Exception ex)
        {
            DetailText.Text = $"状态刷新失败：{ex.Message}";
        }
        finally
        {
            _refreshing = false;
        }
    }

    private void ApplyNodes(NodesInfo info)
    {
        _currentStrategy = info.Strategy;
        StrategyButton.Content = $"策略：{(_currentStrategy == "auto" ? "自动" : "手动")}";
        var signature = BuildNodeSignature(info);
        if (signature == _nodeSignature)
        {
            return;
        }
        _nodeSignature = signature;
        var selectedName = (NodeList.SelectedItem as NodeRow)?.Name;
        var rows = new List<NodeRow>();
        foreach (var node in info.Nodes)
        {
            var latency = node.Ok && node.LatencyMs.HasValue
                ? $"{node.LatencyMs.Value:F0} ms"
                : (node.LastError is { Length: > 0 } ? "不可用" : "未测速");
            var subtitle = $"{node.Server}:{node.Port} · {latency}";
            if (node.Effective)
            {
                subtitle += " · 当前";
            }
            rows.Add(new NodeRow
            {
                Name = node.Name,
                Title = node.Name,
                Subtitle = subtitle,
                Effective = node.Effective,
            });
        }
        _suppressNodeSelection = true;
        try
        {
            NodeList.ItemsSource = rows;
            var restore = rows.FirstOrDefault(row => row.Name == selectedName)
                ?? rows.FirstOrDefault(row => row.Name == info.Effective);
            NodeList.SelectedItem = restore;
        }
        finally
        {
            _suppressNodeSelection = false;
        }
        NodeEmptyText.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        NodeEmptyText.Text = rows.Count == 0 ? "配置里还没有节点，请先在「编辑配置」中添加" : "";
    }

    private static string BuildNodeSignature(NodesInfo info)
    {
        var parts = new List<string> { info.Strategy ?? "", info.Effective ?? "", info.Selected ?? "" };
        foreach (var node in info.Nodes)
        {
            parts.Add($"{node.Name}|{node.Effective}|{node.Ok}|{node.LatencyMs}|{node.LastError}");
        }
        return string.Join("\n", parts);
    }

    private async void OnNodeSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressNodeSelection || _busy || !_daemon.IsRunning)
        {
            return;
        }
        if (NodeList.SelectedItem is not NodeRow row)
        {
            return;
        }
        var ok = await _api.SelectNodeAsync(row.Name);
        FooterText.Text = ok ? $"已切换节点：{row.Name}" : $"切换节点失败：{row.Name}";
        if (ok)
        {
            await RefreshDataAsync(true);
        }
    }

    private async void OnStrategyClick(object sender, RoutedEventArgs e)
    {
        if (_busy || !_daemon.IsRunning)
        {
            return;
        }
        var next = _currentStrategy == "auto" ? "manual" : "auto";
        var ok = await _api.SetStrategyAsync(next);
        FooterText.Text = ok
            ? $"策略已切换为：{(next == "auto" ? "自动" : "手动")}"
            : "切换策略失败";
        if (ok)
        {
            await RefreshDataAsync(true);
        }
    }

    private async void OnRefreshNodesClick(object sender, RoutedEventArgs e)
    {
        if (!_daemon.IsRunning)
        {
            FooterText.Text = "守护进程未运行，无法刷新节点";
            return;
        }
        _nodeSignature = "";
        await RefreshDataAsync(true);
        FooterText.Text = "节点列表已刷新";
    }

    private async void OnProbeClick(object sender, RoutedEventArgs e)
    {
        if (_busy || !_daemon.IsRunning)
        {
            FooterText.Text = _daemon.IsRunning ? "正在处理其他操作…" : "守护进程未运行，无法测速";
            return;
        }
        SetBusy(true);
        ProbeButton.IsEnabled = false;
        FooterText.Text = "正在对全部节点测速（并行进行，约 10~30 秒）…";
        try
        {
            var ok = await _api.ProbeAsync();
            if (ok)
            {
                FooterText.Text = "测速完成，正在刷新节点延迟…";
                _nodeSignature = "";
                await RefreshDataAsync(true);
                FooterText.Text = "测速完成：节点列表已按连通性与延迟更新";
            }
            else
            {
                FooterText.Text = "测速请求失败，请查看日志";
            }
        }
        finally
        {
            SetBusy(false);
            ProbeButton.IsEnabled = _daemon.IsRunning;
        }
    }

    private async void OnSubscriptionClick(object sender, RoutedEventArgs e)
    {
        if (_busy || !_daemon.IsRunning)
        {
            FooterText.Text = _daemon.IsRunning ? "正在处理其他操作…" : "守护进程未运行，无法更新订阅";
            return;
        }
        SetBusy(true);
        SubButton.IsEnabled = false;
        FooterText.Text = "正在拉取订阅并替换节点列表…";
        try
        {
            var ok = await _api.UpdateSubscriptionAsync();
            if (ok)
            {
                FooterText.Text = "订阅已更新，正在刷新节点列表…";
                _nodeSignature = "";
                await RefreshDataAsync(true);
                FooterText.Text = "订阅已更新";
            }
            else
            {
                FooterText.Text = "订阅更新失败（检查网络连通性或订阅地址）";
            }
        }
        finally
        {
            SetBusy(false);
            SubButton.IsEnabled = _daemon.IsRunning;
        }
    }

    private async void OnStartStopClick(object sender, RoutedEventArgs e)
    {
        await ToggleProxyAsync();
    }

    private async void OnRestartClick(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }
        await StopProxyAsync();
        await StartProxyAsync();
    }

    private async Task ToggleProxyAsync()
    {
        if (_busy)
        {
            return;
        }
        if (_daemon.IsRunning)
        {
            await StopProxyAsync();
        }
        else
        {
            await StartProxyAsync();
        }
    }

    private async Task StartProxyAsync()
    {
        if (_busy || _daemon.IsRunning)
        {
            return;
        }
        SetBusy(true);
        DetailText.Text = "正在启动守护进程…";
        try
        {
            var ok = await _daemon.StartAsync();
            if (ok)
            {
                UpdateRunningUi(true);
                _tickCount = 0;
                await RefreshDataAsync(true);
            }
            else
            {
                UpdateRunningUi(false);
                DetailText.Text = string.IsNullOrEmpty(_daemon.LastError) ? "启动失败" : _daemon.LastError;
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task StopProxyAsync()
    {
        if (_busy)
        {
            return;
        }
        SetBusy(true);
        DetailText.Text = "正在停止守护进程…";
        try
        {
            await _daemon.StopAsync();
            UpdateRunningUi(false);
            DetailText.Text = "已停止 · 点击「启用代理」开始运行";
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        StartStopButton.IsEnabled = !busy;
        RestartButton.IsEnabled = !busy && _daemon.IsRunning;
    }

    private void OnEditConfigClick(object sender, RoutedEventArgs e)
    {
        if (!_daemon.EnsureConfig())
        {
            FooterText.Text = _daemon.LastError;
            return;
        }
        OpenWithNotepad(_daemon.ConfigPath);
        FooterText.Text = "保存配置后点击「重载配置」即可生效";
    }

    private async void OnReloadConfigClick(object sender, RoutedEventArgs e)
    {
        if (!_daemon.IsRunning)
        {
            FooterText.Text = "守护进程未运行，无法重载配置";
            return;
        }
        var previousToken = _api.Token;
        var ok = await _api.ReloadAsync();
        if (!ok)
        {
            FooterText.Text = "重载配置失败，请检查配置语法与日志";
            return;
        }
        // 重载成功后再同步：用户可能改了 api 地址（生效需重启代理）
        _api.SetBaseUrl(_daemon.ApiAddress);
        _api.Token = _daemon.ReadToken();
        UpdateFooterAddresses();
        if (previousToken != _api.Token)
        {
            _panelLoaded = false;
            EnsurePanelLoaded();
        }
        _nodeSignature = "";
        await RefreshDataAsync(true);
        FooterText.Text = "配置已重载";
    }

    private void OnOpenConfigDirectoryClick(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(_daemon.DataDirectory);
        Process.Start(new ProcessStartInfo("explorer.exe", _daemon.DataDirectory)
        {
            UseShellExecute = true,
        });
    }

    private void OnOpenLogClick(object sender, RoutedEventArgs e)
    {
        if (!File.Exists(_daemon.LogPath))
        {
            FooterText.Text = "日志文件尚未生成";
            return;
        }
        OpenWithNotepad(_daemon.LogPath);
    }

    private void OnOpenBrowserClick(object sender, RoutedEventArgs e)
    {
        Process.Start(new ProcessStartInfo(_api.PanelUrl) { UseShellExecute = true });
    }

    private static void OpenWithNotepad(string path)
    {
        Process.Start(new ProcessStartInfo("notepad.exe", $"\"{path}\"") { UseShellExecute = true });
    }
}

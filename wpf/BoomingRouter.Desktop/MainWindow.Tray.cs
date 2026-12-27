using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using Drawing = System.Drawing;
using WinForms = System.Windows.Forms;

namespace BoomingRouter.Desktop;

/// <summary>托盘图标、窗口关闭拦截与退出流程。</summary>
public partial class MainWindow
{
    private void InitializeTray()
    {
        try
        {
            var menu = new WinForms.ContextMenuStrip();
            menu.Items.Add("显示主窗口", null, (_, _) => ShowFromTray());
            menu.Items.Add("启动 / 停止代理", null, (_, _) =>
                Dispatcher.BeginInvoke(new Action(async () => await ToggleProxyAsync())));
            menu.Items.Add(new WinForms.ToolStripSeparator());
            menu.Items.Add("退出", null, (_, _) =>
                Dispatcher.BeginInvoke(new Action(async () => await ExitAsync())));
            _tray = new WinForms.NotifyIcon
            {
                Icon = Drawing.SystemIcons.Application,
                Text = "BoomingRouter（已停止）",
                ContextMenuStrip = menu,
                Visible = true,
            };
            _tray.DoubleClick += (_, _) => ShowFromTray();
        }
        catch (Exception error)
        {
            // 兜底捕获全部异常：托盘初始化失败不应让主窗口起不来。
            Debug.WriteLine($"tray init failed: {error.Message}");
            _trayError = error.Message;
            _tray = null;
        }
    }

    private void ShowFromTray()
    {
        Dispatcher.BeginInvoke(new Action(() =>
        {
            Show();
            WindowState = WindowState.Normal;
            Activate();
        }));
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (_exiting)
        {
            return;
        }
        if (_tray is null)
        {
            // 关闭时再试一次：启动瞬间 Explorer 可能尚未就绪，导致首次初始化失败。
            InitializeTray();
        }
        if (_tray is null)
        {
            // 托盘确实不可用：最小化到任务栏而不是直接退出（点 X 不该让代理消失）。
            // 退出请用窗口内的「退出 BoomingRouter」按钮。
            e.Cancel = true;
            if (!_trayFallbackNotified)
            {
                _trayFallbackNotified = true;
                System.Windows.MessageBox.Show(this,
                    $"系统托盘不可用（{_trayError}），窗口已最小化到任务栏。\n\n代理仍在后台运行；需要退出请还原窗口后点击「退出 BoomingRouter」。",
                    "BoomingRouter", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            WindowState = WindowState.Minimized;
            return;
        }
        // 有托盘时关闭窗口只是最小化到托盘，代理继续在后台运行
        e.Cancel = true;
        Hide();
        if (!_balloonShown)
        {
            _balloonShown = true;
            _tray.ShowBalloonTip(1500, "BoomingRouter", "已最小化到托盘，代理继续在后台运行。", WinForms.ToolTipIcon.Info);
        }
    }

    /// <summary>窗口内「退出」按钮：托盘不可用时也能正常退出。</summary>
    private async void OnExitClick(object sender, RoutedEventArgs e)
    {
        await ExitAsync();
    }

    private async Task ExitAsync()
    {
        if (_exiting)
        {
            return;
        }
        _exiting = true;
        _ticker.Stop();
        try
        {
            await _daemon.StopAsync();
        }
        finally
        {
            Close();
        }
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        _ticker.Stop();
        _daemon.Dispose();
        _api.Dispose();
        if (_tray is not null)
        {
            _tray.Visible = false;
            _tray.Dispose();
            _tray = null;
        }
        System.Windows.Application.Current.Shutdown();
    }
}

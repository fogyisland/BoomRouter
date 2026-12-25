using System.Windows;
using System.Windows.Threading;

namespace BoomingRouter.Desktop;

/// <summary>应用入口：统一处理未捕获异常，避免界面静默失败。</summary>
public partial class App : System.Windows.Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        base.OnStartup(e);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        System.Windows.MessageBox.Show(
            $"界面发生未处理的错误：\n{e.Exception.Message}",
            "BoomingRouter",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }
}

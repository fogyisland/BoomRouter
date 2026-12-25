namespace BoomingRouter.Desktop.Services;

/// <summary>界面展示用的数值格式化工具。</summary>
public static class Formatters
{
    /// <summary>把字节数格式化为 B / KB / MB / GB / TB。</summary>
    public static string FormatBytes(long bytes)
    {
        if (bytes < 0)
        {
            bytes = 0;
        }
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        double value = bytes;
        var index = 0;
        while (value >= 1024 && index < units.Length - 1)
        {
            value /= 1024;
            index++;
        }
        return index == 0 ? $"{bytes} B" : $"{value:F1} {units[index]}";
    }

    /// <summary>把每秒字节数格式化为速率文本。</summary>
    public static string FormatRate(double bytesPerSecond)
    {
        if (double.IsNaN(bytesPerSecond) || double.IsInfinity(bytesPerSecond) || bytesPerSecond <= 0)
        {
            return "0 B/s";
        }
        return $"{FormatBytes((long)bytesPerSecond)}/s";
    }

    /// <summary>把运行秒数格式化为 `HH:mm:ss` 或 `N天 HH:mm:ss`。</summary>
    public static string FormatUptime(long seconds)
    {
        if (seconds < 0)
        {
            seconds = 0;
        }
        var span = TimeSpan.FromSeconds(seconds);
        if (span.TotalDays >= 1)
        {
            return $"{(int)span.TotalDays}天 {span.Hours:D2}:{span.Minutes:D2}:{span.Seconds:D2}";
        }
        return $"{(int)span.TotalHours:D2}:{span.Minutes:D2}:{span.Seconds:D2}";
    }
}

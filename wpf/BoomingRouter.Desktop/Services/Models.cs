namespace BoomingRouter.Desktop.Services;

/// <summary>`GET /status` 的响应。</summary>
public sealed class StatusInfo
{
    public string Version { get; set; } = "";
    public string Config { get; set; } = "";
    public string Listen { get; set; } = "";
    public string Api { get; set; } = "";
    public string? Selected { get; set; }
    public string? Effective { get; set; }
    public string Strategy { get; set; } = "";
    public int Nodes { get; set; }
    public int Rules { get; set; }
    public string Default { get; set; } = "";
    public long Generation { get; set; }
    public long UptimeSecs { get; set; }
    public string? Db { get; set; }
    public bool ApiToken { get; set; }
}

/// <summary>`GET /stats` 的响应。</summary>
public sealed class StatsInfo
{
    public long Up { get; set; }
    public long Down { get; set; }
    public double UpRate { get; set; }
    public double DownRate { get; set; }
    public long ConnsTotal { get; set; }
    public long ConnsActive { get; set; }
}

/// <summary>`GET /nodes` 的响应。</summary>
public sealed class NodesInfo
{
    public string? Selected { get; set; }
    public string? Effective { get; set; }
    public string Strategy { get; set; } = "";
    public List<NodeInfo> Nodes { get; set; } = new();
}

/// <summary>单个节点及其健康状态。</summary>
public sealed class NodeInfo
{
    public string Name { get; set; } = "";
    public string Server { get; set; } = "";
    public int Port { get; set; }
    public string Transport { get; set; } = "";
    public string Security { get; set; } = "";
    public string? Flow { get; set; }
    public double? LatencyMs { get; set; }
    public bool Ok { get; set; }
    public int FailStreak { get; set; }
    public string? LastError { get; set; }
    public bool Effective { get; set; }
}

/// <summary>左侧节点列表的显示行。</summary>
public sealed class NodeRow
{
    public string Name { get; init; } = "";
    public string Title { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public bool Effective { get; init; }

    /// <summary>供无障碍与默认文本渲染使用的纯文本形式。</summary>
    public override string ToString()
    {
        return string.IsNullOrEmpty(Subtitle) ? Title : $"{Title}  ·  {Subtitle}";
    }
}

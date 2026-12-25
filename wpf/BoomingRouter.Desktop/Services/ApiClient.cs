using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;

namespace BoomingRouter.Desktop.Services;

/// <summary>本地控制接口的客户端（地址来自配置文件 `api` 指令，可动态切换）。</summary>
public sealed class ApiClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
    };

    private readonly HttpClient _http;
    /// <summary>长超时客户端：测速、订阅更新等耗时请求（与 `_http` 共享连接池）。</summary>
    private readonly HttpClient _longHttp;
    private string _baseUrl;
    private string _token = "";

    public ApiClient(string baseUrl)
    {
        _baseUrl = baseUrl.TrimEnd('/');
        var handler = new SocketsHttpHandler
        {
            // 本机回环接口绝不能走系统代理，否则会代理到自己形成回环
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
        };
        _http = new HttpClient(handler)
        {
            BaseAddress = new Uri(_baseUrl + "/"),
            Timeout = TimeSpan.FromSeconds(4),
        };
        _longHttp = new HttpClient(handler)
        {
            BaseAddress = new Uri(_baseUrl + "/"),
            Timeout = TimeSpan.FromSeconds(150),
        };
    }

    /// <summary>当前控制接口基地址（如 http://127.0.0.1:9090）。</summary>
    public string BaseUrl => _baseUrl;

    /// <summary>切换控制接口地址（配置文件里的 `api` 指令可能被用户修改）。</summary>
    public void SetBaseUrl(string baseUrl)
    {
        var normalized = baseUrl.TrimEnd('/');
        if (string.IsNullOrEmpty(normalized) || normalized == _baseUrl)
        {
            return;
        }
        _baseUrl = normalized;
        _http.BaseAddress = new Uri(_baseUrl + "/");
        _longHttp.BaseAddress = new Uri(_baseUrl + "/");
    }

    /// <summary>控制接口访问令牌（来自配置文件 `api_token`，留空表示不校验）。</summary>
    public string Token
    {
        get => _token;
        set => _token = value ?? "";
    }

    /// <summary>面板地址（携带 token 时附加查询参数）。</summary>
    public string PanelUrl
    {
        get
        {
            var url = _baseUrl + "/ui";
            return string.IsNullOrEmpty(_token)
                ? url
                : $"{url}?token={Uri.EscapeDataString(_token)}";
        }
    }

    /// <summary>探测守护进程是否在运行。</summary>
    public async Task<bool> IsAliveAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromMilliseconds(1500));
            using var response = await SendAsync(HttpMethod.Get, "status", null, timeout.Token)
                .ConfigureAwait(false);
            return response.IsSuccessStatusCode;
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>读取运行状态。</summary>
    public async Task<StatusInfo?> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        return await GetJsonAsync<StatusInfo>("status", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>读取流量与连接统计。</summary>
    public async Task<StatsInfo?> GetStatsAsync(CancellationToken cancellationToken = default)
    {
        return await GetJsonAsync<StatsInfo>("stats", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>读取节点列表与健康状态。</summary>
    public async Task<NodesInfo?> GetNodesAsync(CancellationToken cancellationToken = default)
    {
        return await GetJsonAsync<NodesInfo>("nodes", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>切换当前节点。</summary>
    public Task<bool> SelectNodeAsync(string name, CancellationToken cancellationToken = default)
    {
        return PostAsync($"select?name={Uri.EscapeDataString(name)}", cancellationToken);
    }

    /// <summary>切换节点选择策略（manual / auto）。</summary>
    public Task<bool> SetStrategyAsync(string value, CancellationToken cancellationToken = default)
    {
        return PostAsync($"strategy?value={Uri.EscapeDataString(value)}", cancellationToken);
    }

    /// <summary>重新加载配置文件。</summary>
    public Task<bool> ReloadAsync(CancellationToken cancellationToken = default)
    {
        return PostAsync("reload", cancellationToken);
    }

    /// <summary>请求守护进程优雅退出。</summary>
    public async Task<bool> ShutdownAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            using var response = await SendAsync(HttpMethod.Post, "shutdown", null, timeout.Token)
                .ConfigureAwait(false);
            return response.IsSuccessStatusCode;
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>对全部节点测速一轮（耗时约等于 probe_timeout，用长超时通道）。</summary>
    public Task<bool> ProbeAsync(CancellationToken cancellationToken = default)
    {
        return PostLongAsync("probe", cancellationToken);
    }

    /// <summary>立即拉取订阅并替换节点列表。</summary>
    public Task<bool> UpdateSubscriptionAsync(CancellationToken cancellationToken = default)
    {
        return PostLongAsync("subscription/update", cancellationToken);
    }

    private async Task<T?> GetJsonAsync<T>(string path, CancellationToken cancellationToken)
        where T : class
    {
        try
        {
            using var response = await SendAsync(HttpMethod.Get, path, null, cancellationToken)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }
            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            return await JsonSerializer.DeserializeAsync<T>(stream, JsonOptions, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException or IOException)
        {
            return null;
        }
    }

    private async Task<bool> PostAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            using var response = await SendAsync(HttpMethod.Post, path, EmptyBody(), cancellationToken)
                .ConfigureAwait(false);
            return response.IsSuccessStatusCode;
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>长超时 POST（测速 / 订阅更新等可能超过普通请求超时的端点）。</summary>
    private async Task<bool> PostLongAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = EmptyBody() };
            if (!string.IsNullOrEmpty(_token))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
            }
            using var response = await _longHttp.SendAsync(request, cancellationToken)
                .ConfigureAwait(false);
            return response.IsSuccessStatusCode;
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            return false;
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        HttpContent? content,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, path) { Content = content };
        if (!string.IsNullOrEmpty(_token))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        }
        return await _http.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken)
            .ConfigureAwait(false);
    }

    private static HttpContent EmptyBody()
    {
        var content = new ByteArrayContent(Array.Empty<byte>());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        return content;
    }

    public void Dispose()
    {
        _http.Dispose();
        _longHttp.Dispose();
    }
}

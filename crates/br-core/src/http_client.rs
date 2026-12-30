//! 最小 HTTP/1.1 客户端，仅用于抓取订阅与连通性探测。
//!
//! 只支持 GET：明文 `http://` 与 `https://`（走自研 TLS 1.3），
//! 自动跟随最多 `max_redirects` 次重定向，支持 `Content-Length`、`Transfer-Encoding: chunked`
//! 与"读到连接关闭"三种响应体结束方式。响应体与响应头都有硬上限，防止被异常响应拖垮。

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{Error, Result};
use crate::tls::{self, TlsConfig, VerifyMode};

/// 响应头最大长度。
const MAX_HEADER_BYTES: usize = 32 * 1024;
/// 默认响应体上限。
const DEFAULT_MAX_BODY: usize = 8 * 1024 * 1024;

/// 解析后的 HTTP 响应。
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn body_text(&self) -> Result<String> {
        String::from_utf8(self.body.clone())
            .map_err(|_| Error::protocol("HTTP response body is not valid UTF-8"))
    }
}

/// 解析后的 URL。
#[derive(Debug, Clone)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let (scheme, rest) = text
            .split_once("://")
            .ok_or_else(|| Error::config(format!("invalid URL {text:?}: missing scheme")))?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80u16,
            "https" => 443u16,
            other => {
                return Err(Error::unsupported(format!(
                    "URL scheme {other:?} is not supported"
                )))
            }
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], rest[index..].to_string()),
            None => (rest, "/".to_string()),
        };
        if authority.is_empty() {
            return Err(Error::config(format!("invalid URL {text:?}: empty host")));
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (host, tail) = stripped
                .split_once(']')
                .ok_or_else(|| Error::config(format!("invalid URL {text:?}: bad IPv6 host")))?;
            let port = match tail.strip_prefix(':') {
                Some(port_text) => port_text
                    .parse()
                    .map_err(|_| Error::config(format!("invalid URL {text:?}: bad port")))?,
                None if tail.is_empty() => default_port,
                None => return Err(Error::config(format!("invalid URL {text:?}: bad host"))),
            };
            (host.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port_text)) => {
                    let port = port_text
                        .parse()
                        .map_err(|_| Error::config(format!("invalid URL {text:?}: bad port")))?;
                    (host.to_string(), port)
                }
                None => (authority.to_string(), default_port),
            }
        };
        if host.is_empty() {
            return Err(Error::config(format!("invalid URL {text:?}: empty host")));
        }
        Ok(Self {
            scheme,
            host,
            port,
            path,
        })
    }

    fn host_header(&self) -> String {
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default_port {
            if self.host.contains(':') {
                format!("[{}]", self.host)
            } else {
                self.host.clone()
            }
        } else if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host_header())
    }
}

/// 通用 HTTP 请求参数（方法、请求头、请求体、响应体上限）。
#[derive(Debug, Clone, Copy)]
pub struct RequestOptions<'a> {
    pub method: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
    pub max_body: usize,
}

/// 对 `url` 发起 GET 请求并跟随重定向。
pub async fn get(url: &str, timeout: Duration) -> Result<HttpResponse> {
    get_with_limit(url, timeout, DEFAULT_MAX_BODY, 5).await
}

/// 通过本地 SOCKS5 代理执行 GET 请求。
pub async fn get_via_socks5(
    url: &str,
    proxy_addr: &str,
    timeout: Duration,
) -> Result<HttpResponse> {
    get_with_limit_via(url, Some(proxy_addr), timeout, DEFAULT_MAX_BODY, 5).await
}

/// 对 `url` 发起 POST 请求（无请求体，不跟随重定向）。
pub async fn post(url: &str, timeout: Duration) -> Result<HttpResponse> {
    let parsed = Url::parse(url)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let options = RequestOptions {
        method: "POST",
        headers: &[],
        body: &[],
        max_body: DEFAULT_MAX_BODY,
    };
    tokio::time::timeout_at(deadline, send_once(&parsed, &options, None))
        .await
        .map_err(|_| Error::Timeout)?
}

/// 发起一次不跟随重定向的 HTTP 请求（支持自定义方法、请求头与请求体）。
///
/// `headers` 中的 `Host` / `Content-Length` 会被忽略（由本函数统一生成），
/// 含换行符的头名/头值会被拒绝，避免请求头注入。
pub async fn request(url: &str, options: RequestOptions<'_>, timeout: Duration) -> Result<HttpResponse> {
    let parsed = Url::parse(url)?;
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout_at(deadline, send_once(&parsed, &options, None))
        .await
        .map_err(|_| Error::Timeout)?
}

/// 带响应体上限与重定向次数限制的 GET。
pub async fn get_with_limit(
    url: &str,
    timeout: Duration,
    max_body: usize,
    max_redirects: usize,
) -> Result<HttpResponse> {
    get_with_limit_via(url, None, timeout, max_body, max_redirects).await
}

async fn get_with_limit_via(
    url: &str,
    proxy_addr: Option<&str>,
    timeout: Duration,
    max_body: usize,
    max_redirects: usize,
) -> Result<HttpResponse> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut current = url.trim().to_string();
    let mut redirects = 0usize;
    loop {
        let parsed = Url::parse(&current)?;
        let options = RequestOptions {
            method: "GET",
            headers: &[],
            body: &[],
            max_body,
        };
        let response = tokio::time::timeout_at(deadline, send_once(&parsed, &options, proxy_addr))
            .await
            .map_err(|_| Error::Timeout)??;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response
                .header("location")
                .ok_or_else(|| Error::protocol("HTTP redirect without Location header"))?;
            if redirects >= max_redirects {
                return Err(Error::protocol(format!(
                    "too many HTTP redirects (limit {max_redirects})"
                )));
            }
            redirects += 1;
            current = resolve_location(&parsed, location)?;
            continue;
        }
        return Ok(response);
    }
}

fn resolve_location(base: &Url, location: &str) -> Result<String> {
    let location = location.trim();
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if let Some(rest) = location.strip_prefix("//") {
        return Ok(format!("{}://{}", base.scheme, rest));
    }
    if location.starts_with('/') {
        return Ok(format!("{}{}", base.origin(), location));
    }
    // 相对路径：拼到 base 的目录部分
    let directory = match base.path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    };
    Ok(format!("{}{}/{}", base.origin(), directory, location))
}

async fn connect_via_socks5(proxy_addr: &str, host: &str, port: u16) -> Result<TcpStream> {
    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| Error::Io(e).context(&format!("SOCKS5 proxy connect {proxy_addr}")))?;
    tcp.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| Error::Io(e).context("SOCKS5 greeting write"))?;
    let mut method_resp = [0u8; 2];
    tcp.read_exact(&mut method_resp)
        .await
        .map_err(|e| Error::Io(e).context("SOCKS5 greeting read"))?;
    if method_resp[0] != 0x05 || method_resp[1] != 0x00 {
        return Err(Error::protocol("SOCKS5 proxy rejected no-auth greeting"));
    }
    let host_bytes = host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(Error::config("SOCKS5 target host too long"));
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&req)
        .await
        .map_err(|e| Error::Io(e).context("SOCKS5 connect write"))?;
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head)
        .await
        .map_err(|e| Error::Io(e).context("SOCKS5 connect reply"))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(Error::protocol(format!(
            "SOCKS5 proxy CONNECT failed with code {}",
            head[1]
        )));
    }
    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len)
                .await
                .map_err(|e| Error::Io(e).context("SOCKS5 domain len"))?;
            len[0] as usize + 2
        }
        other => {
            return Err(Error::protocol(format!(
                "SOCKS5 unexpected atyp {other:#x}"
            )))
        }
    };
    let mut discard = vec![0u8; skip];
    tcp.read_exact(&mut discard)
        .await
        .map_err(|e| Error::Io(e).context("SOCKS5 bound addr"))?;
    Ok(tcp)
}

async fn connect_direct_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let address = format!("{host}:{port}");
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| Error::Io(e).context(&format!("HTTP resolve {address}")))?
        .collect();
    if addrs.is_empty() {
        return Err(Error::protocol(format!("HTTP resolve {address}: no addresses")));
    }
    // 分离 IPv4 / IPv6 并交替尝试（每地址单次超时 4s），避免坏 IPv6 地址把整个 20s 超时耗尽。
    let mut v4 = addrs.iter().copied().filter(|a| a.is_ipv4());
    let mut v6 = addrs.iter().copied().filter(|a| a.is_ipv6());
    let mut ordered = Vec::with_capacity(addrs.len());
    loop {
        match (v4.next(), v6.next()) {
            (Some(a), Some(b)) => {
                ordered.push(a);
                ordered.push(b);
            }
            (Some(a), None) => ordered.push(a),
            (None, Some(b)) => ordered.push(b),
            (None, None) => break,
        }
    }
    let per_addr = if ordered.len() > 1 {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(15)
    };
    let mut last_err: Option<std::io::Error> = None;
    for addr in ordered {
        match tokio::time::timeout(per_addr, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connect {addr} timed out"),
                ));
            }
        }
    }
    Err(Error::Io(
        last_err.unwrap_or_else(|| std::io::Error::other("no reachable address")),
    )
    .context(&format!("HTTP connect {address}")))
}

async fn send_once(
    url: &Url,
    options: &RequestOptions<'_>,
    proxy_addr: Option<&str>,
) -> Result<HttpResponse> {
    let max_body = options.max_body;
    for (name, value) in options.headers {
        if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            return Err(Error::protocol("invalid HTTP request header"));
        }
    }
    let tcp = match proxy_addr {
        Some(proxy) => connect_via_socks5(proxy, &url.host, url.port).await?,
        None => connect_direct_tcp(&url.host, url.port).await?,
    };
    let mut stream: Box<dyn AsyncStream> = match url.scheme.as_str() {
        "http" => Box::new(tcp),
        "https" => {
            let config = TlsConfig {
                server_name: url.host.clone(),
                alpn: vec!["http/1.1".to_string()],
                verify: VerifyMode::Chain,
                reality: None,
                shadowtls_password: None,
                shuffle_extensions: true,
                fingerprint: crate::tls::hello::Fingerprint::Chrome,
            };
            Box::new(tls::connect(tcp, &config).await?)
        }
        other => {
            return Err(Error::unsupported(format!(
                "URL scheme {other:?} is not supported"
            )))
        }
    };

    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: BOOMRouter/0.1\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n",
        options.method,
        url.path,
        url.host_header(),
        options.body.len()
    );
    for (name, value) in options.headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| Error::Io(e).context("HTTP request write"))?;
    if !options.body.is_empty() {
        stream
            .write_all(options.body)
            .await
            .map_err(|e| Error::Io(e).context("HTTP request body write"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| Error::Io(e).context("HTTP request flush"))?;

    // 读响应头
    let mut buffer = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() >= MAX_HEADER_BYTES {
            return Err(Error::protocol("HTTP response header too large"));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|e| Error::Io(e).context("HTTP response read"))?;
        if read == 0 {
            return Err(Error::protocol(
                "HTTP connection closed before response header completed",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let leftover = buffer[header_end..].to_vec();
    let head_text = std::str::from_utf8(&buffer[..header_end - 4])
        .map_err(|_| Error::protocol("HTTP response header is not valid UTF-8"))?;
    let (status, headers) = parse_response_head(head_text)?;
    let is_chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
    });
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| {
            value
                .trim()
                .parse::<usize>()
                .map_err(|_| Error::protocol("invalid HTTP Content-Length"))
        })
        .transpose()?;

    // 读响应体
    let mut raw = leftover;
    let body = if is_chunked {
        loop {
            if let Some(decoded) = try_decode_chunked(&raw, max_body)? {
                break decoded;
            }
            if raw.len() > max_body + 64 * 1024 {
                return Err(Error::protocol("HTTP chunked body exceeds limit"));
            }
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|e| Error::Io(e).context("HTTP chunked body read"))?;
            if read == 0 {
                return Err(Error::protocol("HTTP chunked body truncated"));
            }
            raw.extend_from_slice(&chunk[..read]);
        }
    } else if let Some(expected) = content_length {
        if expected > max_body {
            return Err(Error::protocol(format!(
                "HTTP response body too large: {expected} bytes (limit {max_body})"
            )));
        }
        while raw.len() < expected {
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|e| Error::Io(e).context("HTTP body read"))?;
            if read == 0 {
                return Err(Error::protocol("HTTP body truncated"));
            }
            raw.extend_from_slice(&chunk[..read]);
        }
        raw.truncate(expected);
        raw
    } else {
        loop {
            if raw.len() > max_body {
                return Err(Error::protocol(format!(
                    "HTTP response body exceeds limit ({max_body} bytes)"
                )));
            }
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|e| Error::Io(e).context("HTTP body read"))?;
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..read]);
        }
        raw
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// 对象安全的异步流别名（TLS 流与 TCP 流统一装箱）。
trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn parse_response_head(head: &str) -> Result<(u16, Vec<(String, String)>)> {
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::protocol("HTTP response is empty"))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(Error::protocol(format!(
            "unexpected HTTP response status line: {status_line:?}"
        )));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| Error::protocol(format!("invalid HTTP status code {code:?}")))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::protocol("malformed HTTP header line"))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok((status, headers))
}

/// 尝试解码 chunked 响应体；数据不足返回 `Ok(None)`。
fn try_decode_chunked(data: &[u8], max_body: usize) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = match find_crlf(&data[pos..]) {
            Some(offset) => pos + offset,
            None => return Ok(None),
        };
        let size_text = std::str::from_utf8(&data[pos..line_end])
            .map_err(|_| Error::protocol("invalid chunk size line"))?;
        let size_part = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_part, 16)
            .map_err(|_| Error::protocol(format!("invalid chunk size {size_part:?}")))?;
        pos = line_end + 2;
        if size == 0 {
            // 末尾可能有 trailer，直到空行为止；数据未到齐就继续等
            loop {
                let end = match find_crlf(&data[pos..]) {
                    Some(offset) => pos + offset,
                    None => return Ok(None),
                };
                let is_empty = end == pos;
                pos = end + 2;
                if is_empty {
                    return Ok(Some(out));
                }
            }
        }
        let next = match pos.checked_add(size) {
            Some(value) => value,
            None => {
                return Err(Error::protocol(
                    "HTTP chunk size overflows the address space",
                ))
            }
        };
        let chunk_end = match next.checked_add(2) {
            Some(value) => value,
            None => {
                return Err(Error::protocol(
                    "HTTP chunk size overflows the address space",
                ))
            }
        };
        if out
            .len()
            .checked_add(size)
            .is_none_or(|total| total > max_body)
        {
            return Err(Error::protocol(format!(
                "HTTP chunked body exceeds limit ({max_body} bytes)"
            )));
        }
        if data.len() < chunk_end {
            return Ok(None);
        }
        out.extend_from_slice(&data[pos..next]);
        if &data[next..chunk_end] != b"\r\n" {
            return Err(Error::protocol("chunk data not followed by CRLF"));
        }
        pos = chunk_end;
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|window| window == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// 临时诊断（`cargo test -p br-core -- --ignored diag_tls_public`）：
    /// 用自研 TLS 直连公网 HTTPS，验证与主流服务器（BoringSSL / OpenSSL）
    /// 的兼容性。
    #[test]
    #[ignore]
    fn diag_tls_public() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            for url in [
                "https://www.cloudflare.com/cdn-cgi/trace",
                "https://api.github.com/zen",
            ] {
                match get(url, Duration::from_secs(15)).await {
                    Ok(response) => {
                        let body = String::from_utf8_lossy(&response.body);
                        let head: String = body.chars().take(80).collect();
                        eprintln!("[diag] {url} -> status {} body {:?}", response.status, head);
                    }
                    Err(error) => eprintln!("[diag] {url} -> ERROR {error}"),
                }
            }
        });
    }

    #[test]
    fn url_parses_http_https_and_ipv6() {
        let url = Url::parse("https://example.com/sub?token=a").unwrap();
        assert_eq!(url.scheme, "https");
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 443);
        assert_eq!(url.path, "/sub?token=a");
        assert_eq!(url.host_header(), "example.com");

        let url = Url::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(url.port, 8080);
        assert_eq!(url.path, "/");
        assert_eq!(url.host_header(), "127.0.0.1:8080");

        let url = Url::parse("https://[2001:db8::1]:8443/x").unwrap();
        assert_eq!(url.host, "2001:db8::1");
        assert_eq!(url.port, 8443);
        assert_eq!(url.host_header(), "[2001:db8::1]:8443");

        assert!(Url::parse("ftp://example.com").is_err());
        assert!(Url::parse("example.com").is_err());
        assert!(Url::parse("http://").is_err());
        assert!(Url::parse("http://example.com:99999").is_err());
    }

    #[test]
    fn location_resolution_handles_absolute_and_relative() {
        let base = Url::parse("https://example.com/a/b?x=1").unwrap();
        assert_eq!(
            resolve_location(&base, "https://other.com/z").unwrap(),
            "https://other.com/z"
        );
        assert_eq!(
            resolve_location(&base, "/root").unwrap(),
            "https://example.com/root"
        );
        assert_eq!(
            resolve_location(&base, "//cdn.example.com/f").unwrap(),
            "https://cdn.example.com/f"
        );
        assert_eq!(
            resolve_location(&base, "c").unwrap(),
            "https://example.com/a/c"
        );
    }

    #[test]
    fn chunked_decoder_handles_split_input_and_trailers() {
        let full = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(try_decode_chunked(full, 1024).unwrap().unwrap(), b"Wikipedia");
        for cut in 1..full.len() {
            assert!(
                try_decode_chunked(&full[..cut], 1024).unwrap().is_none(),
                "cut at {cut} should be incomplete"
            );
        }
        let with_trailer = b"3\r\nabc\r\n0\r\nX-Trailer: 1\r\n\r\n";
        assert_eq!(
            try_decode_chunked(with_trailer, 1024).unwrap().unwrap(),
            b"abc"
        );
        assert!(try_decode_chunked(b"zz\r\nabc\r\n", 1024).is_err());
        assert!(try_decode_chunked(b"5\r\nabcde\r\n0\r\n\r\n", 4).is_err());
    }

    async fn spawn_http_server(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = socket.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            socket.write_all(&response).await.unwrap();
            let _ = socket.shutdown().await;
        });
        format!("http://{address}")
    }

    #[tokio::test]
    async fn get_follows_redirect_and_reads_content_length() {
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address_b = listener_b.local_addr().unwrap();
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address_a = listener_a.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener_a.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = socket.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request_text = String::from_utf8_lossy(&request);
            assert!(request_text.starts_with("GET /start HTTP/1.1\r\n"));
            assert!(request_text.contains(&format!("Host: {address_a}\r\n")));
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{address_b}/final\r\nContent-Length: 0\r\n\r\n"
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        tokio::spawn(async move {
            let (mut socket, _) = listener_b.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = socket.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request_text = String::from_utf8_lossy(&request);
            assert!(request_text.starts_with("GET /final HTTP/1.1\r\n"));
            let body = b"vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls#n";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(body).await.unwrap();
        });

        let url = format!("http://{address_a}/start");
        let response = get(&url, Duration::from_secs(5)).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.header("content-type"), Some("text/plain"));
        assert!(String::from_utf8(response.body).unwrap().starts_with("vless://"));
    }

    #[tokio::test]
    async fn get_decodes_chunked_body() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n".to_vec();
        let base = spawn_http_server(response).await;
        let response = get(&format!("{base}/x"), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"Wikipedia");
    }

    #[tokio::test]
    async fn get_rejects_oversized_body_and_too_many_redirects() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789".to_vec();
        let base = spawn_http_server(response).await;
        let error = get_with_limit(&format!("{base}/x"), Duration::from_secs(5), 4, 5)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Protocol(_)));

        // 自指重定向
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = match listener.accept().await {
                    Ok(value) => value,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = socket.read(&mut request).await;
                    let response = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{address}/loop\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        let error = get(&format!("http://{address}/loop"), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Protocol(_)));
    }
}

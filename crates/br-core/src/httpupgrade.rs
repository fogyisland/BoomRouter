//! HTTPUpgrade 客户端传输（Xray `transport/internet/httpupgrade`）。
//!
//! 握手与 WebSocket 的 HTTP/1.1 Upgrade 相同，但升级成功后**不使用帧封装**，
//! 直接把底层字节流当作隧道使用：
//!
//! ```text
//! GET <path> HTTP/1.1
//! Host: <host>
//! Upgrade: websocket
//! Connection: Upgrade
//! Sec-WebSocket-Key: <base64>
//! Sec-WebSocket-Version: 13
//! ```
//!
//! 服务端回复 `101 Switching Protocols` 后，后续所有字节都原样透传。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::{Error, Result};

/// 握手响应头读取上限。
const MAX_HANDSHAKE_RESPONSE: usize = 16 * 1024;

/// HTTPUpgrade 握手参数。
#[derive(Debug, Clone)]
pub struct HttpUpgradeConfig {
    /// `Host` 请求头（通常为 `host` 或 `host:port`）
    pub host: String,
    /// 请求路径，必须以 `/` 开头，可携带查询串
    pub path: String,
    /// 额外请求头
    pub extra_headers: Vec<(String, String)>,
}

impl HttpUpgradeConfig {
    pub fn new(host: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            path: path.into(),
            extra_headers: Vec::new(),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.host.is_empty() || self.host.len() > 255 {
            return Err(Error::config("httpupgrade host length out of range"));
        }
        if self.path.is_empty() || !self.path.starts_with('/') {
            return Err(Error::config("httpupgrade path must start with '/'"));
        }
        if self.path.len() > 4096 {
            return Err(Error::config("httpupgrade path too long"));
        }
        if self.host.bytes().any(is_header_unsafe) || self.path.bytes().any(is_header_unsafe) {
            return Err(Error::config(
                "httpupgrade host/path contains control characters",
            ));
        }
        for (name, value) in &self.extra_headers {
            if name.is_empty()
                || name.bytes().any(|b| is_header_unsafe(b) || b == b':' || b == b' ')
                || value.bytes().any(is_header_unsafe)
            {
                return Err(Error::config(format!(
                    "invalid httpupgrade extra header {name:?}"
                )));
            }
        }
        Ok(())
    }
}

fn is_header_unsafe(byte: u8) -> bool {
    byte == b'\r' || byte == b'\n' || byte == 0
}

/// 在底层流上完成 HTTPUpgrade 升级，返回裸字节流。
pub async fn connect<S>(mut io: S, config: &HttpUpgradeConfig) -> Result<HttpUpgradeStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    config.validate()?;
    let rng = SystemRandom::new();
    let mut key_bytes = [0u8; 16];
    rng.fill(&mut key_bytes)
        .map_err(|_| Error::internal("system random generator failed"))?;
    let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

    let mut request = String::with_capacity(256);
    request.push_str("GET ");
    request.push_str(&config.path);
    request.push_str(" HTTP/1.1\r\nHost: ");
    request.push_str(&config.host);
    request.push_str("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    request.push_str(&key);
    request.push_str("\r\nSec-WebSocket-Version: 13\r\n");
    for (name, value) in &config.extra_headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    io.write_all(request.as_bytes())
        .await
        .map_err(|e| Error::Io(e).context("httpupgrade handshake write"))?;
    io.flush()
        .await
        .map_err(|e| Error::Io(e).context("httpupgrade handshake flush"))?;

    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() >= MAX_HANDSHAKE_RESPONSE {
            return Err(Error::protocol(
                "httpupgrade handshake response header too large",
            ));
        }
        let read = io
            .read(&mut chunk)
            .await
            .map_err(|e| Error::Io(e).context("httpupgrade handshake read"))?;
        if read == 0 {
            return Err(Error::protocol(
                "httpupgrade handshake: connection closed before response header",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let leftover = buffer.split_off(header_end);
    let head = &buffer[..header_end - 4];
    let head = std::str::from_utf8(head)
        .map_err(|_| Error::protocol("httpupgrade handshake response is not valid UTF-8"))?;
    validate_response(head)?;

    Ok(HttpUpgradeStream {
        io,
        leftover,
        leftover_pos: 0,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn validate_response(head: &str) -> Result<()> {
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| Error::protocol("httpupgrade handshake: empty response"))?;
    let mut status_parts = status.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    let code = status_parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") || code != "101" {
        return Err(Error::protocol(format!(
            "httpupgrade handshake rejected: {status}"
        )));
    }
    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::protocol("httpupgrade handshake: malformed header line"))?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            has_upgrade = value.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection_upgrade = value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        }
    }
    if !has_upgrade {
        return Err(Error::protocol(
            "httpupgrade handshake: missing Upgrade: websocket",
        ));
    }
    if !has_connection_upgrade {
        return Err(Error::protocol(
            "httpupgrade handshake: missing Connection: Upgrade",
        ));
    }
    Ok(())
}

/// 升级后的裸字节流，实现 `AsyncRead` / `AsyncWrite`。
pub struct HttpUpgradeStream<S> {
    io: S,
    leftover: Vec<u8>,
    leftover_pos: usize,
}

impl<S> HttpUpgradeStream<S> {
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpUpgradeStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.leftover_pos < this.leftover.len() {
            let available = &this.leftover[this.leftover_pos..];
            let take = buf.remaining().min(available.len());
            buf.put_slice(&available[..take]);
            this.leftover_pos += take;
            if this.leftover_pos == this.leftover.len() {
                this.leftover.clear();
                this.leftover_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpUpgradeStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn read_request<S: AsyncRead + Unpin>(io: &mut S) -> String {
        let mut buffer = Vec::new();
        let mut byte = [0u8; 1];
        while !buffer.ends_with(b"\r\n\r\n") {
            io.read_exact(&mut byte).await.unwrap();
            buffer.push(byte[0]);
        }
        String::from_utf8(buffer).unwrap()
    }

    #[tokio::test]
    async fn handshake_and_raw_echo_round_trip() {
        let (client_io, mut server_io) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let request = read_request(&mut server_io).await;
            assert!(request.starts_with("GET /up?ed=2048 HTTP/1.1\r\n"));
            assert!(request.contains("Host: cdn.example.com\r\n"));
            assert!(request.contains("Upgrade: websocket\r\n"));
            assert!(request.contains("Connection: Upgrade\r\n"));
            assert!(request.contains("Sec-WebSocket-Version: 13\r\n"));
            assert!(request.contains("X-Test: 1\r\n"));
            // 响应与紧随其后的原始隧道数据一起写出，检验剩余字节不会被吞掉
            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello ",
                )
                .await
                .unwrap();
            let mut buf = [0u8; 5];
            server_io.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"world");
            server_io.write_all(b"back").await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut config = HttpUpgradeConfig::new("cdn.example.com", "/up?ed=2048");
        config
            .extra_headers
            .push(("X-Test".to_string(), "1".to_string()));
        let mut stream = connect(client_io, &config).await.unwrap();
        let mut first = [0u8; 6];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"hello ");
        stream.write_all(b"world").await.unwrap();
        stream.flush().await.unwrap();
        let mut second = [0u8; 4];
        stream.read_exact(&mut second).await.unwrap();
        assert_eq!(&second, b"back");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_non_101_and_missing_upgrade_headers() {
        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let _ = read_request(&mut server_io).await;
            server_io
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let config = HttpUpgradeConfig::new("example.com", "/up");
        let error = match connect(client_io, &config).await {
            Ok(_) => panic!("expected rejection"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::Protocol(_)));
        server.await.unwrap();

        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let _ = read_request(&mut server_io).await;
            server_io
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let config = HttpUpgradeConfig::new("example.com", "/up");
        let error = match connect(client_io, &config).await {
            Ok(_) => panic!("expected missing-header failure"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::Protocol(_)));
        server.await.unwrap();
    }

    #[test]
    fn config_validation_rejects_header_injection() {
        assert!(HttpUpgradeConfig::new("example.com", "up").validate().is_err());
        assert!(HttpUpgradeConfig::new("bad\r\nhost", "/up").validate().is_err());
        let mut config = HttpUpgradeConfig::new("example.com", "/up");
        config
            .extra_headers
            .push(("Bad Name".to_string(), "v".to_string()));
        assert!(config.validate().is_err());
    }
}

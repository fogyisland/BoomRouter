//! XHTTP（Xray `transport/internet/splithttp`）客户端。
//!
//! 当前实现 `stream-one` 模式：客户端用一个 `POST` 请求把上行数据流式发出，
//! 服务端在同一个响应体里流式返回下行数据。
//!
//! 线路：`TLS(ALPN=h2) → HTTP/2 → XHTTP 请求`。
//!
//! 请求特征（与 Xray 客户端一致）：
//!
//! - 方法 `POST`，路径为配置路径（Xray 的会话 ID 放在路径里，故路径以 `/` 结尾）；
//! - `Content-Type: application/grpc`；
//! - 浏览器风格请求头（`Sec-Fetch-*`、`Priority` 等）；
//! - `Referer` 头里带 `x_padding` 随机填充（100~1000 个 `X`）。
//!
//! 服务端（Xray）在 `auto` / `stream-one` / `stream-up` 模式下都接受这种请求。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::error::{Error, Result};

/// 填充长度下限（与 Xray `GetNormalizedXPaddingBytes` 一致）。
const PADDING_MIN: usize = 100;
/// 填充长度上限。
const PADDING_MAX: usize = 1000;
/// 单次上行分片上限。
const MAX_UPLINK_CHUNK: usize = 16 * 1024;

/// XHTTP 参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XHttpConfig {
    /// 请求路径（必须以 `/` 开头）。
    pub path: String,
    /// `Host` 头（缺省用节点 SNI 或服务器地址）。
    pub host: Option<String>,
    /// 额外请求头。
    pub extra_headers: Vec<(String, String)>,
}

impl Default for XHttpConfig {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: None,
            extra_headers: Vec::new(),
        }
    }
}

impl XHttpConfig {
    /// 参数自检。
    pub fn validate(&self) -> Result<()> {
        if self.path.is_empty() || !self.path.starts_with('/') {
            return Err(Error::config("xhttp path must start with '/'"));
        }
        if self.path.len() > 4096 {
            return Err(Error::config("xhttp path is too long"));
        }
        if self.path.bytes().any(|byte| byte == b'\r' || byte == b'\n' || byte == 0) {
            return Err(Error::config("xhttp path contains control characters"));
        }
        for (name, value) in &self.extra_headers {
            if name.is_empty()
                || name.bytes().any(|byte| byte == b':' || byte == b' ' || byte == b'\r' || byte == b'\n')
                || value.bytes().any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                return Err(Error::config(format!(
                    "invalid xhttp extra header {name:?}"
                )));
            }
        }
        Ok(())
    }

    /// 规范化路径：Xray 的会话 ID 默认放在路径里，因此路径以 `/` 结尾。
    pub fn normalized_path(&self) -> String {
        if self.path.ends_with('/') {
            self.path.clone()
        } else {
            format!("{}/", self.path)
        }
    }
}

/// 生成 `x_padding` 填充串（Xray 默认使用重复的 `X`）。
fn generate_padding() -> String {
    let length = PADDING_MIN + (random_byte() as usize % (PADDING_MAX - PADDING_MIN + 1));
    "X".repeat(length)
}

fn random_byte() -> u8 {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buffer = [0u8; 1];
    let rng = SystemRandom::new();
    match rng.fill(&mut buffer) {
        Ok(()) => buffer[0],
        Err(_) => 0x58,
    }
}

/// 组装请求头。
fn build_request(config: &XHttpConfig) -> Result<Request<()>> {
    let host = config.host.clone().unwrap_or_default();
    let path = config.normalized_path();
    let padding = generate_padding();
    let referer = format!("https://{host}{path}?x_padding={padding}");
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("https://{host}{path}"))
        .header("user-agent", crate::grpc::DEFAULT_USER_AGENT)
        .header("accept", "*/*")
        .header("accept-language", "en-US,en;q=0.9")
        .header("cache-control", "no-cache")
        .header("pragma", "no-cache")
        .header("sec-ch-ua", "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"")
        .header("sec-ch-ua-mobile", "?0")
        .header("sec-ch-ua-platform", "\"Windows\"")
        .header("sec-fetch-dest", "empty")
        .header("sec-fetch-mode", "cors")
        .header("sec-fetch-site", "same-origin")
        .header("priority", "u=1, i")
        .header("referer", referer)
        .header("content-type", "application/grpc");
    for (name, value) in &config.extra_headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|error| Error::internal(format!("xhttp request build failed: {error}")))
}

/// XHTTP 流：上行写入 HTTP/2 DATA 帧，下行从响应体读取。
pub struct XHttpStream {
    /// 上行发送端。
    uplink: mpsc::UnboundedSender<Bytes>,
    /// 下行接收端。
    downlink: mpsc::UnboundedReceiver<Vec<u8>>,
    /// 已收到但尚未交付的下行数据。
    pending_in: VecDeque<u8>,
    /// 待发送的上行数据。
    pending_out: Option<Bytes>,
    finished: bool,
}

impl XHttpStream {
    /// 上行是否已关闭。
    fn is_closed(&self) -> bool {
        self.uplink.is_closed()
    }
}

impl AsyncRead for XHttpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.pending_in.is_empty() {
                let take = this.pending_in.len().min(buf.remaining());
                let chunk: Vec<u8> = this.pending_in.drain(..take).collect();
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match this.downlink.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.pending_in.extend(chunk);
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for XHttpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp stream is closed",
            )));
        }
        if this.pending_out.is_none() {
            let take = buf.len().min(MAX_UPLINK_CHUNK);
            this.pending_out = Some(Bytes::copy_from_slice(&buf[..take]));
        }
        let data = this.pending_out.clone().expect("pending chunk present");
        if this.uplink.send(data.clone()).is_err() {
            this.pending_out = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp uplink is closed",
            )));
        }
        this.pending_out = None;
        Poll::Ready(Ok(buf.len().min(MAX_UPLINK_CHUNK)))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.finished {
            this.finished = true;
            // 关闭上行通道：发送端被丢弃后，任务会结束 HTTP/2 流。
            drop(this.uplink.clone());
        }
        Poll::Ready(Ok(()))
    }
}

/// 建立 XHTTP 隧道（`stream-one` 模式，HTTP/2）。
pub async fn connect<S>(io: S, config: &XHttpConfig) -> Result<XHttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    config.validate()?;
    let (mut sender, connection) = h2::client::handshake(io)
        .await
        .map_err(|error| Error::internal(format!("xhttp h2 handshake failed: {error}")))?;

    tokio::spawn(async move {
        if let Err(error) = connection.await {
            crate::debug!("xhttp h2 connection ended: {error}");
        }
    });

    let request = build_request(config)?;
    let (response, send_stream) = sender
        .send_request(request, false)
        .map_err(|error| Error::internal(format!("xhttp request failed: {error}")))?;

    // 上行：把本地写入的数据转成 HTTP/2 DATA 帧。
    let (uplink_tx, mut uplink_rx) = mpsc::unbounded_channel::<Bytes>();
    tokio::spawn(async move {
        let mut send = send_stream;
        while let Some(chunk) = uplink_rx.recv().await {
            // h2 内部按对端窗口做流控，这里直接投递即可。
            if let Err(error) = send.send_data(chunk, false) {
                crate::debug!("xhttp uplink failed: {error}");
                break;
            }
        }
        let _ = send.send_data(Bytes::new(), true);
    });

    // 下行：把响应体拆成字节流。
    let (downlink_tx, downlink_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let response = match response.await {
            Ok(response) => response,
            Err(error) => {
                crate::debug!("xhttp response failed: {error}");
                return;
            }
        };
        if response.status() != http::StatusCode::OK {
            crate::debug!("xhttp unexpected status: {}", response.status());
            return;
        }
        let mut body = response.into_body();
        while let Some(chunk) = body.data().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    crate::debug!("xhttp body failed: {error}");
                    break;
                }
            };
            if downlink_tx.send(chunk.to_vec()).is_err() {
                break;
            }
        }
    });

    Ok(XHttpStream {
        uplink: uplink_tx,
        downlink: downlink_rx,
        pending_in: VecDeque::new(),
        pending_out: None,
        finished: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_path_like_xray() {
        let mut config = XHttpConfig::default();
        assert_eq!(config.normalized_path(), "/");
        config.path = "/xhttp".to_string();
        assert_eq!(config.normalized_path(), "/xhttp/");
        config.path = "/xhttp/".to_string();
        assert_eq!(config.normalized_path(), "/xhttp/");
    }

    #[test]
    fn builds_browser_like_request() {
        let config = XHttpConfig {
            path: "/xhttp".to_string(),
            host: Some("example.com".to_string()),
            extra_headers: Vec::new(),
        };
        let request = build_request(&config).unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/xhttp/");
        assert_eq!(request.headers().get("content-type").unwrap(), "application/grpc");
        let referer = request.headers().get("referer").unwrap().to_str().unwrap();
        assert!(referer.contains("x_padding="));
        assert!(referer.starts_with("https://example.com/xhttp/?"));
    }

    #[test]
    fn rejects_invalid_configuration() {
        let mut config = XHttpConfig {
            path: "xhttp".to_string(),
            ..XHttpConfig::default()
        };
        assert!(config.validate().is_err());
        config.path = "/ok".to_string();
        config.extra_headers.push(("Bad Name".to_string(), "v".to_string()));
        assert!(config.validate().is_err());
    }
}

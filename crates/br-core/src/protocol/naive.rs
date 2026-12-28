//! NaïveProxy 出站客户端（TLS + HTTP/2 `CONNECT` 隧道）。
//!
//! 链路：`TCP → TLS(ALPN=h2) → HTTP/2 CONNECT host:port`
//!
//! 对齐 NaïveProxy 客户端协议要素：
//! - 使用 HTTP/2 `CONNECT` 方法，`:authority` 为 `host:port`（IPv6 带方括号）；
//! - 携带 `proxy-authorization: Basic ...`（若配置了用户名/密码）；
//! - 可选携带 `padding` 请求头（16–32 字节随机可见 ASCII），对抗固定长度特征检测。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use bytes::{Buf, Bytes};
use http::Request;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::{NodeConfig, ProtocolAuth, Security};
use crate::dial::{connect_tcp, connect_tls, timeout_at};
use crate::error::{Error, Result};
use crate::grpc::DEFAULT_USER_AGENT;
use crate::outbound::BoxStream;
use crate::protocol::address::Address;

/// 经 NaïveProxy 出站节点建立 TCP 隧道。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let tcp = connect_tcp(node, deadline).await?;
    let io: BoxStream = match &node.security {
        Security::None => Box::new(tcp),
        Security::Tls { .. } => Box::new(connect_tls(node, tcp, deadline).await?),
        Security::Reality { .. } | Security::ShadowTls { .. } => {
            return Err(Error::unsupported(
                "naive outbound only supports tls or plain tcp",
            ))
        }
    };

    let (username, password, padding) = match &node.auth {
        ProtocolAuth::Naive {
            username,
            password,
            padding,
        } => (username.as_deref(), password.as_deref(), *padding),
        _ => return Err(Error::internal("naive outbound called with non-naive auth")),
    };

    let (mut sender, connection) = timeout_at(
        deadline,
        async {
            h2::client::Builder::new()
                .handshake::<_, Bytes>(io)
                .await
                .map_err(|e| Error::Protocol(format!("naive h2 handshake: {e}")))
        },
        "naive h2 handshake",
    )
    .await?;

    tokio::spawn(async move {
        let _ = connection.await;
    });

    let authority = format_authority(address, port);
    let mut builder = Request::builder()
        .method("CONNECT")
        .uri(authority.as_str())
        .header("user-agent", DEFAULT_USER_AGENT);

    if let Some(auth_header) = basic_auth_header(username, password) {
        builder = builder.header("proxy-authorization", auth_header);
    }
    if padding {
        builder = builder.header("padding", random_padding_value());
    }

    let request = builder
        .body(())
        .map_err(|e| Error::Protocol(format!("naive build CONNECT request: {e}")))?;

    let (response_fut, send_stream) = sender
        .send_request(request, false)
        .map_err(|e| Error::Protocol(format!("naive h2 send_request: {e}")))?;

    let response = timeout_at(
        deadline,
        async {
            response_fut
                .await
                .map_err(|e| Error::Protocol(format!("naive CONNECT response: {e}")))
        },
        "naive CONNECT response",
    )
    .await?;

    if !response.status().is_success() {
        return Err(Error::Auth(format!(
            "naive CONNECT rejected with HTTP {}",
            response.status()
        )));
    }

    Ok(Box::new(H2ConnectStream::new(send_stream, response.into_body())))
}

fn format_authority(address: &Address, port: u16) -> String {
    match address {
        Address::Ip(std::net::IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
        _ => format!("{address}:{port}"),
    }
}

fn basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    if username.is_none() && password.is_none() {
        return None;
    }
    let creds = format!("{}:{}", username.unwrap_or(""), password.unwrap_or(""));
    let encoded = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
    Some(format!("Basic {encoded}"))
}

fn random_padding_value() -> String {
    let rng = SystemRandom::new();
    let mut raw = [0u8; 24];
    let _ = rng.fill(&mut raw);
    let len = 16 + (raw[0] as usize % 17);
    raw.iter()
        .take(len)
        .map(|&b| {
            // 可见非空 HTTP header 字符（! .. ~，避开引号与空格）
            let ch = b'!' + (b % 93);
            if ch == b'"' || ch == b'\\' {
                b'~'
            } else {
                ch
            }
        })
        .map(char::from)
        .collect()
}

/// 将 `h2` 双向流适配为 `AsyncRead + AsyncWrite`。
struct H2ConnectStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: Bytes,
    eof: bool,
}

impl H2ConnectStream {
    fn new(send: h2::SendStream<Bytes>, recv: h2::RecvStream) -> Self {
        Self {
            send,
            recv,
            read_buf: Bytes::new(),
            eof: false,
        }
    }
}

impl AsyncRead for H2ConnectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.recv).poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    if !chunk.is_empty() {
                        self.read_buf = chunk;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(format!("naive h2 read: {e}"))));
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2ConnectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let n = buf.len().min(cap);
                let data = Bytes::copy_from_slice(&buf[..n]);
                self.send
                    .send_data(data, false)
                    .map_err(|e| io::Error::other(format!("naive h2 write: {e}")))?;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::other(format!("naive h2 capacity: {e}"))))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "naive h2 stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn naive_connect_tunnels_data_over_h2() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut h2_conn = h2::server::handshake(tcp).await.unwrap();
            let (req, mut respond) = h2_conn.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), http::Method::CONNECT);
            assert_eq!(req.uri().authority().unwrap().as_str(), "example.com:443");
            assert!(req.headers().get("proxy-authorization").is_some());
            assert!(req.headers().get("padding").is_some());

            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut recv = req.into_body();
            tokio::spawn(async move {
                while let Some(Ok(chunk)) = recv.data().await {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    let _ = send.send_data(chunk, false);
                }
                let _ = send.send_data(Bytes::new(), true);
            });
            while h2_conn.accept().await.is_some() {}
        });

        let uri = format!("naive+http://alice:bob@127.0.0.1:{}#test", addr.port());
        let node = NodeConfig::parse_uri(&uri).unwrap();
        let mut stream = connect(
            &node,
            &Address::Domain("example.com".to_string()),
            443,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        stream.write_all(b"hello naive").await.unwrap();
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello naive");
        drop(stream);
        server.abort();
    }
}

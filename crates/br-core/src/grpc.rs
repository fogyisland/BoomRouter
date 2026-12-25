//! gRPC 传输（Xray `transport/internet/grpc`）。
//!
//! 线路：`TLS(ALPN=h2) → HTTP/2 → gRPC 双向流`。
//!
//! gRPC 消息帧（[gRPC 规范](https://grpc.io/docs/what-is-grpc/core-concepts/)）：
//!
//! ```text
//! [压缩标志(1)=0][长度(4, 大端)][消息]
//! ```
//!
//! 消息体是 Xray 的 `Hunk` protobuf：`field 1 = bytes`，即
//! `0x0A + 变长长度 + 载荷`。每次写入对应一条消息，读取同样按消息切分。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::{Request, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::error::{Error, Result};

/// 默认 `User-Agent`（与 Chrome 一致）。
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
Chrome/131.0.0.0 Safari/537.36";

/// gRPC 参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcConfig {
    /// 服务名（Xray 默认空串，线路路径为 `//Tun`）。
    pub service_name: String,
    /// 覆盖 `:authority`（缺省用节点 SNI）。
    pub authority: Option<String>,
    /// `User-Agent` 头。
    pub user_agent: String,
    /// 多路模式（方法名 `TunMulti`）。
    pub multi_mode: bool,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            service_name: String::new(),
            authority: None,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            multi_mode: false,
        }
    }
}

impl GrpcConfig {
    /// 参数自检。
    pub fn validate(&self) -> Result<()> {
        if self.service_name.len() > 255 {
            return Err(Error::config("grpc service name is too long"));
        }
        if self.service_name.contains('/') {
            return Err(Error::config("grpc service name must not contain '/'"));
        }
        if self
            .authority
            .as_deref()
            .map(|value| value.contains('\r') || value.contains('\n'))
            .unwrap_or(false)
        {
            return Err(Error::config("grpc authority contains control characters"));
        }
        Ok(())
    }

    /// 线路路径：`/{service}/{method}`。
    pub fn path(&self) -> String {
        let method = if self.multi_mode { "TunMulti" } else { "Tun" };
        format!("/{}/{}", self.service_name, method)
    }
}

/// 把载荷编码成一条 gRPC 消息（`Hunk` protobuf）。
fn encode_hunk(payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(payload.len() + 10);
    message.push(0x0a);
    write_varint(&mut message, payload.len() as u64);
    message.extend_from_slice(payload);
    message
}

/// 把载荷编码成完整的 gRPC 帧。
fn encode_frame(payload: &[u8]) -> Bytes {
    let message = encode_hunk(payload);
    let mut frame = BytesMut::with_capacity(message.len() + 5);
    frame.extend_from_slice(&[0u8]);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    frame.freeze()
}

/// 从 `Hunk` protobuf 中取出载荷。
fn decode_hunk(message: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let tag = read_varint(message, &mut pos)?;
    if tag != 0x0a {
        return Err(Error::protocol(format!(
            "grpc hunk: unexpected protobuf field {tag:#x}"
        )));
    }
    let length = read_varint(message, &mut pos)? as usize;
    let end = pos
        .checked_add(length)
        .ok_or_else(|| Error::protocol("grpc hunk: length overflow"))?;
    if end > message.len() {
        return Err(Error::protocol("grpc hunk: truncated payload"));
    }
    Ok(message[pos..end].to_vec())
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = match data.get(*pos) {
            Some(value) => *value,
            None => return Err(Error::protocol("grpc: truncated varint")),
        };
        *pos += 1;
        if shift >= 64 {
            return Err(Error::protocol("grpc: varint overflow"));
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

/// 尝试从缓冲区解析出一条完整的 gRPC 消息，返回 `(载荷, 消耗字节数)`。
fn parse_frame(buffer: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
    if buffer.len() < 5 {
        return Ok(None);
    }
    if buffer[0] != 0 {
        return Err(Error::protocol(
            "grpc: compressed messages are not supported",
        ));
    }
    let length = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    if length > 16 * 1024 * 1024 {
        return Err(Error::protocol(format!(
            "grpc: message too large: {length} bytes"
        )));
    }
    if buffer.len() < 5 + length {
        return Ok(None);
    }
    let payload = decode_hunk(&buffer[5..5 + length])?;
    Ok(Some((payload, 5 + length)))
}

/// 建立 gRPC 隧道。
pub async fn connect<S>(io: S, config: &GrpcConfig) -> Result<GrpcStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    config.validate()?;
    let (mut sender, connection) = h2::client::handshake(io)
        .await
        .map_err(|error| Error::internal(format!("grpc h2 handshake failed: {error}")))?;

    // HTTP/2 连接需要持续驱动。
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            crate::debug!("grpc h2 connection ended: {error}");
        }
    });

    let authority = config.authority.clone().unwrap_or_default();
    let request = Request::builder()
        .method("POST")
        .uri(format!("https://{authority}{}", config.path()))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", config.user_agent.clone())
        .body(())
        .map_err(|error| Error::internal(format!("grpc request build failed: {error}")))?;

    let (response, send_stream) = sender
        .send_request(request, false)
        .map_err(|error| Error::internal(format!("grpc request failed: {error}")))?;

    let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let response = match response.await {
            Ok(response) => response,
            Err(error) => {
                crate::debug!("grpc response failed: {error}");
                return;
            }
        };
        if response.status() != StatusCode::OK {
            crate::debug!("grpc unexpected status: {}", response.status());
            return;
        }
        let mut body = response.into_body();
        let mut buffer = BytesMut::new();
        while let Some(chunk) = body.data().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    crate::debug!("grpc body failed: {error}");
                    break;
                }
            };
            buffer.extend_from_slice(&chunk);
            loop {
                match parse_frame(&buffer) {
                    Ok(Some((payload, consumed))) => {
                        let _ = buffer.split_to(consumed);
                        if tx.send(payload).is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        crate::debug!("grpc frame parse failed: {error}");
                        return;
                    }
                }
            }
        }
    });

    Ok(GrpcStream {
        send: send_stream,
        inbound: rx,
        pending_in: VecDeque::new(),
        pending_out: None,
        reserved: false,
        finished: false,
    })
}

/// gRPC 隧道流。
pub struct GrpcStream {
    send: h2::SendStream<Bytes>,
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
    pending_in: VecDeque<u8>,
    pending_out: Option<(Bytes, usize)>,
    reserved: bool,
    finished: bool,
}

impl GrpcStream {
    fn fail(error: io::Error) -> io::Error {
        error
    }
}

impl AsyncRead for GrpcStream {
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
            match this.inbound.poll_recv(cx) {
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

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.pending_out.is_none() {
            let payload = encode_frame(buf);
            let length = buf.len();
            this.pending_out = Some((payload, length));
            this.reserved = false;
        }
        let (data, length) = this
            .pending_out
            .as_ref()
            .map(|(data, length)| (data.clone(), *length))
            .expect("pending frame present");
        if !this.reserved {
            this.send.reserve_capacity(data.len());
            this.reserved = true;
        }
        match this.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.pending_out = None;
                this.reserved = false;
                Poll::Ready(Err(Self::fail(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "grpc stream is closed",
                ))))
            }
            Poll::Ready(Some(Err(error))) => {
                this.pending_out = None;
                this.reserved = false;
                Poll::Ready(Err(Self::fail(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("grpc send failed: {error}"),
                ))))
            }
            Poll::Ready(Some(Ok(capacity))) => {
                if capacity < data.len() {
                    return Poll::Pending;
                }
                match this.send.send_data(data, false) {
                    Ok(()) => {
                        this.pending_out = None;
                        this.reserved = false;
                        Poll::Ready(Ok(length))
                    }
                    Err(error) => {
                        this.pending_out = None;
                        this.reserved = false;
                        Poll::Ready(Err(Self::fail(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            format!("grpc send failed: {error}"),
                        ))))
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.finished {
            this.finished = true;
            this.send.send_reset(h2::Reason::CANCEL);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_hunk_and_frame_layout() {
        let frame = encode_frame(b"abc");
        assert_eq!(frame[0], 0);
        // 消息长度 = 1(标签) + 1(变长长度) + 3
        assert_eq!(&frame[1..5], &5u32.to_be_bytes()[..]);
        assert_eq!(frame[5], 0x0a);
        assert_eq!(frame[6], 3);
        assert_eq!(&frame[7..10], b"abc");
    }

    #[test]
    fn decodes_hunk_payload() {
        let message = encode_hunk(b"hello");
        assert_eq!(decode_hunk(&message).unwrap(), b"hello");
        assert!(decode_hunk(&[0x12, 0x01, 0x00]).is_err());
        assert!(decode_hunk(&[0x0a, 0x05, 0x01]).is_err());
    }

    #[test]
    fn parses_frames_from_a_stream() {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&encode_frame(b"one"));
        buffer.extend_from_slice(&encode_frame(b"two"));
        let (first, consumed) = parse_frame(&buffer).unwrap().unwrap();
        assert_eq!(first, b"one");
        let rest = &buffer[consumed..];
        let (second, _) = parse_frame(rest).unwrap().unwrap();
        assert_eq!(second, b"two");
        // 数据不足时返回 None
        assert!(parse_frame(&[0, 0, 0, 0, 9]).unwrap().is_none());
    }

    #[test]
    fn builds_paths_like_xray() {
        let mut config = GrpcConfig::default();
        assert_eq!(config.path(), "//Tun");
        config.multi_mode = true;
        assert_eq!(config.path(), "//TunMulti");
        config.service_name = "GunService".to_string();
        assert_eq!(config.path(), "/GunService/TunMulti");
    }

    #[test]
    fn rejects_invalid_configuration() {
        let mut config = GrpcConfig {
            service_name: "bad/name".to_string(),
            ..GrpcConfig::default()
        };
        assert!(config.validate().is_err());
        config.service_name = String::new();
        config.authority = Some("bad\r\nhost".to_string());
        assert!(config.validate().is_err());
    }
}

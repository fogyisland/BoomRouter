//! Trojan 协议客户端。
//!
//! 请求格式（trojan-gfw 规范）：
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! CMD ATYP ADDR PORT CRLF
//! ```
//!
//! `CMD` 取 `0x01`（TCP）或 `0x03`（UDP）；地址部分与 SOCKS5 相同的 ATYP 编码。

use std::time::Duration;

use tokio::io::AsyncWriteExt;

use crate::config::NodeConfig;
use crate::crypto::sha224;
use crate::dial::{connect_transport, timeout_at};
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::address::Address;

/// TCP 连接指令。
pub const COMMAND_TCP: u8 = 0x01;
/// UDP 转发指令。
pub const COMMAND_UDP: u8 = 0x03;

/// 构造 Trojan 请求头。
pub fn request_header(
    password: &str,
    command: u8,
    address: &Address,
    port: u16,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64 + 1 + 1 + 255 + 2 + 2);
    out.extend_from_slice(sha224::hex(password.as_bytes()).as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(command);
    address.encode(&mut out)?;
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// 经 Trojan 节点建立到 `address:port` 的字节流。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = connect_transport(node, deadline).await?;
    let password = match &node.auth {
        crate::config::ProtocolAuth::Trojan { password } => password.clone(),
        _ => return Err(Error::internal("trojan node without a password")),
    };
    let header = request_header(&password, COMMAND_TCP, address, port)?;
    timeout_at(
        deadline,
        async {
            stream
                .write_all(&header)
                .await
                .map_err(|e| Error::Io(e).context("trojan request header write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("trojan request header flush"))
        },
        "trojan request header",
    )
    .await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_trojan_request_header() {
        let header = request_header("password", COMMAND_TCP, &Address::Domain("a.com".into()), 443)
            .unwrap();
        // 56 字节十六进制 SHA-224 + CRLF + CMD + ATYP + 域名 + 端口 + CRLF
        assert_eq!(&header[..56], sha224::hex(b"password").as_bytes());
        assert_eq!(&header[56..58], b"\r\n");
        assert_eq!(header[58], COMMAND_TCP);
        assert_eq!(header[59], crate::protocol::address::ATYP_DOMAIN);
        assert_eq!(header[60], 5, "域名长度字节");
        assert_eq!(&header[61..66], b"a.com");
        assert_eq!(&header[66..68], &443u16.to_be_bytes());
        assert_eq!(&header[68..70], b"\r\n");
    }

    #[test]
    fn encodes_ipv4_target() {
        let address = Address::parse("1.2.3.4").unwrap();
        let header = request_header("pw", COMMAND_UDP, &address, 53).unwrap();
        assert_eq!(header[58], COMMAND_UDP);
        assert_eq!(header[59], crate::protocol::address::ATYP_IPV4);
        assert_eq!(&header[60..64], &[1, 2, 3, 4]);
        assert_eq!(&header[64..66], &53u16.to_be_bytes());    }
}

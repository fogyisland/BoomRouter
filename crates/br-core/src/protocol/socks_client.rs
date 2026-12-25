//! SOCKS5 / HTTP 出站客户端。
//!
//! - SOCKS5：RFC 1928 握手，支持无认证与用户名/密码认证（RFC 1929）。
//! - HTTP：`CONNECT host:port HTTP/1.1` 正向代理。

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::{NodeConfig, ProtocolAuth};
use crate::dial::{connect_tcp, connect_tls, timeout_at};
use base64::Engine;

use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::address::{Address, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};

/// SOCKS5 版本号。
const SOCKS5: u8 = 0x05;
/// 用户名/密码认证子协议版本。
const AUTH_VERSION: u8 = 0x01;
/// 「无认证」方法。
const METHOD_NONE: u8 = 0x00;
/// 「用户名/密码」方法。
const METHOD_USERPASS: u8 = 0x02;
/// CONNECT 命令。
const CMD_CONNECT: u8 = 0x01;

/// 经 SOCKS5 出站节点建立连接。
pub async fn connect_socks5(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let tcp = connect_tcp(node, deadline).await?;
    let mut stream: BoxStream = match &node.security {
        crate::config::Security::None => Box::new(tcp),
        crate::config::Security::Tls { .. } => Box::new(connect_tls(node, tcp, deadline).await?),
        crate::config::Security::Reality { .. } => {
            return Err(Error::unsupported(
                "socks5 outbound does not support the reality security layer",
            ))
        }
        crate::config::Security::ShadowTls { password, sni } => Box::new(
            timeout_at(
                deadline,
                crate::protocol::shadowtls::connect(tcp, password, sni),
                "shadowtls handshake",
            )
            .await?,
        ),
    };
    let (username, password) = match &node.auth {
        ProtocolAuth::Socks5 { username, password } => (username.clone(), password.clone()),
        _ => return Err(Error::internal("socks5 node without credentials")),
    };

    // 1) 方法协商
    let methods: Vec<u8> = if username.is_some() || password.is_some() {
        vec![METHOD_USERPASS, METHOD_NONE]
    } else {
        vec![METHOD_NONE]
    };
    let mut greeting = vec![SOCKS5, methods.len() as u8];
    greeting.extend_from_slice(&methods);
    timeout_at(
        deadline,
        async {
            stream
                .write_all(&greeting)
                .await
                .map_err(|e| Error::Io(e).context("socks5 greeting write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("socks5 greeting flush"))
        },
        "socks5 greeting",
    )
    .await?;

    let mut reply = [0u8; 2];
    timeout_at(
        deadline,
        async {
            stream
                .read_exact(&mut reply)
                .await
                .map_err(|e| Error::Io(e).context("socks5 greeting reply read"))
        },
        "socks5 greeting reply",
    )
    .await?;
    if reply[0] != SOCKS5 {
        return Err(Error::protocol(format!(
            "socks5 server replied with version {:#04x}",
            reply[0]
        )));
    }
    match reply[1] {
        METHOD_NONE => {}
        METHOD_USERPASS => {
            let user = username.unwrap_or_default();
            let pass = password.unwrap_or_default();
            let mut auth = vec![AUTH_VERSION, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            timeout_at(
                deadline,
                async {
                    stream
                        .write_all(&auth)
                        .await
                        .map_err(|e| Error::Io(e).context("socks5 auth write"))?;
                    stream
                        .flush()
                        .await
                        .map_err(|e| Error::Io(e).context("socks5 auth flush"))
                },
                "socks5 auth",
            )
            .await?;
            let mut auth_reply = [0u8; 2];
            timeout_at(
                deadline,
                async {
                    stream
                        .read_exact(&mut auth_reply)
                        .await
                        .map_err(|e| Error::Io(e).context("socks5 auth reply read"))
                },
                "socks5 auth reply",
            )
            .await?;
            if auth_reply[1] != 0 {
                return Err(Error::protocol(
                    "socks5 username/password authentication failed",
                ));
            }
        }
        other => {
            return Err(Error::protocol(format!(
                "socks5 server requires unsupported auth method {other:#04x}"
            )))
        }
    }

    // 2) 发起 CONNECT
    let mut request = vec![SOCKS5, CMD_CONNECT, 0x00];
    match address {
        Address::Ip(ip) => {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    request.push(ATYP_IPV4);
                    request.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    request.push(ATYP_IPV6);
                    request.extend_from_slice(&v6.octets());
                }
            }
        }
        Address::Domain(domain) => {
            request.push(ATYP_DOMAIN);
            request.push(domain.len() as u8);
            request.extend_from_slice(domain.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    timeout_at(
        deadline,
        async {
            stream
                .write_all(&request)
                .await
                .map_err(|e| Error::Io(e).context("socks5 connect request write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("socks5 connect request flush"))
        },
        "socks5 connect request",
    )
    .await?;

    let mut head = [0u8; 4];
    timeout_at(
        deadline,
        async {
            stream
                .read_exact(&mut head)
                .await
                .map_err(|e| Error::Io(e).context("socks5 connect reply read"))
        },
        "socks5 connect reply",
    )
    .await?;
    if head[1] != 0 {
        return Err(Error::protocol(format!(
            "socks5 connect failed with code {:#04x}",
            head[1]
        )));
    }
    // 读取绑定地址（长度取决于 ATYP）。
    let bound_len = match head[3] {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_DOMAIN => {
            let mut length = [0u8; 1];
            timeout_at(
                deadline,
                async {
                    stream
                        .read_exact(&mut length)
                        .await
                        .map_err(|e| Error::Io(e).context("socks5 bound address read"))
                },
                "socks5 bound address",
            )
            .await?;
            length[0] as usize + 2
        }
        other => {
            return Err(Error::protocol(format!(
                "socks5 reply has unsupported address type {other:#04x}"
            )))
        }
    };
    let mut bound = vec![0u8; bound_len];
    timeout_at(
        deadline,
        async {
            stream
                .read_exact(&mut bound)
                .await
                .map_err(|e| Error::Io(e).context("socks5 bound address read"))
        },
        "socks5 bound address",
    )
    .await?;
    Ok(stream)
}

/// 经 HTTP 正向代理建立连接（`CONNECT` 隧道）。
pub async fn connect_http(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let tcp = connect_tcp(node, deadline).await?;
    let mut stream: BoxStream = match &node.security {
        crate::config::Security::None => Box::new(tcp),
        crate::config::Security::Tls { .. } => Box::new(connect_tls(node, tcp, deadline).await?),
        crate::config::Security::Reality { .. } => {
            return Err(Error::unsupported(
                "http outbound does not support the reality security layer",
            ))
        }
        crate::config::Security::ShadowTls { password, sni } => Box::new(
            timeout_at(
                deadline,
                crate::protocol::shadowtls::connect(tcp, password, sni),
                "shadowtls handshake",
            )
            .await?,
        ),
    };
    let (username, password) = match &node.auth {
        ProtocolAuth::Http { username, password } => (username.clone(), password.clone()),
        _ => return Err(Error::internal("http node without credentials")),
    };

    let host = match address {
        Address::Domain(domain) => domain.clone(),
        Address::Ip(ip) => ip.to_string(),
    };
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut request = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: BoomingRouter/0.1\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(user) = &username {
        let credentials = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", user, password.clone().unwrap_or_default()));
        request.push_str(&format!("Proxy-Authorization: Basic {credentials}\r\n"));
    }
    request.push_str("\r\n");
    timeout_at(
        deadline,
        async {
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|e| Error::Io(e).context("http connect request write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("http connect request flush"))
        },
        "http connect request",
    )
    .await?;

    // 读取响应头，确认状态码。
    let mut head = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        let read = timeout_at(
            deadline,
            async {
                stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| Error::Io(e).context("http connect response read"))
            },
            "http connect response",
        )
        .await?;
        if read == 0 {
            return Err(Error::protocol(
                "http proxy closed the connection before replying",
            ));
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            return Err(Error::protocol("http proxy response head is too large"));
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status_line = text.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(code) if (200..300).contains(&code) => Ok(stream),
        Some(code) => Err(Error::protocol(format!(
            "http proxy refused the tunnel with status {code}"
        ))),
        None => Err(Error::protocol(format!(
            "http proxy sent an invalid status line: {status_line:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// 起一个假的 SOCKS5 服务端，返回它看到的请求字节。
    async fn fake_socks5(auth: bool) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut buffer = [0u8; 512];
            // 方法协商
            let read = stream.read(&mut buffer).await.unwrap();
            seen.extend_from_slice(&buffer[..read]);
            if auth {
                stream.write_all(&[SOCKS5, METHOD_USERPASS]).await.unwrap();
                let read = stream.read(&mut buffer).await.unwrap();
                seen.extend_from_slice(&buffer[..read]);
                stream.write_all(&[AUTH_VERSION, 0x00]).await.unwrap();
            } else {
                stream.write_all(&[SOCKS5, METHOD_NONE]).await.unwrap();
            }
            // CONNECT 请求
            let read = stream.read(&mut buffer).await.unwrap();
            seen.extend_from_slice(&buffer[..read]);
            stream
                .write_all(&[SOCKS5, 0x00, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            seen
        });
        (format!("{address}"), handle)
    }

    #[tokio::test]
    async fn socks5_handshake_completes() {
        let (address, handle) = fake_socks5(false).await;
        let (host, port) = address.rsplit_once(':').unwrap();
        let node = NodeConfig::parse_uri(&format!("socks5://{host}:{port}")).unwrap();
        let stream = connect_socks5(
            &node,
            &Address::Domain("example.com".into()),
            443,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        drop(stream);
        let seen = handle.await.unwrap();
        assert_eq!(seen[0], SOCKS5);
        assert_eq!(seen[2], METHOD_NONE);
        // CONNECT 请求里应包含目标域名
        assert!(seen
            .windows(11)
            .any(|window| window == b"example.com"));
    }
}

//! 跳板客户端：普通代理流量经云端中继转发。
//!
//! 流程：
//! 1. 向中继控制面申请隧道票据（目标用 `*` 表示由本次连接指定）；
//! 2. 连接票据里下发的数据面地址，发送 `TICKET <票据>\n` 与 `TARGET <host:port>\n`；
//! 3. 等待中继回 `OK\n`（或 `ERR <原因>\n`）；
//! 4. 之后的字节流即隧道数据。

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::config::{NodeConfig, ProtocolAuth};
use crate::error::{Error, Result};
use crate::http_client::{self, RequestOptions};
use crate::json::Value;
use crate::node::RelayAuth;
use crate::outbound::BoxStream;
use crate::protocol::address::Address;

/// 控制面请求体上限。
const MAX_RESPONSE: usize = 64 * 1024;

/// 经跳板节点建立到 `address:port` 的字节流。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    let ProtocolAuth::Relay(auth) = &node.auth else {
        return Err(Error::internal("relay node without relay credentials"));
    };
    let deadline = tokio::time::Instant::now() + timeout;

    // 1) 申请票据（目标由本次连接指定）。
    let ticket = request_ticket(auth, node, deadline).await?;

    // 2) 连接数据面（控制面下发 TLS 指纹时走 pin 证书的 TLS）并完成握手。
    let mut stream = match tokio::time::timeout_at(
        deadline,
        crate::pool::relay_tls::connect(&ticket.data_plane, Some(ticket.tls_sha256.as_str())),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(Error::Timeout.context("relay data plane connect")),
    };
    stream.set_nodelay(true);

    let target = format_target(address, port);
    let handshake = format!("TICKET {}\nTARGET {}\n", ticket.ticket, target);
    match tokio::time::timeout_at(deadline, stream.write_all(handshake.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(Error::Io(error).context("relay handshake write")),
        Err(_) => return Err(Error::Timeout.context("relay handshake write")),
    }
    match tokio::time::timeout_at(deadline, stream.flush()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(Error::Io(error).context("relay handshake flush")),
        Err(_) => return Err(Error::Timeout.context("relay handshake flush")),
    }

    // 3) 等待中继确认。
    let reply = read_line(&mut stream, deadline).await?;
    let reply = reply.trim();
    if let Some(reason) = reply.strip_prefix("ERR") {
        return Err(Error::protocol(format!(
            "relay refused the tunnel: {}",
            reason.trim()
        )));
    }
    if reply != "OK" {
        return Err(Error::protocol(format!(
            "unexpected relay handshake reply: {reply:?}"
        )));
    }
    Ok(Box::new(stream))
}

/// 票据信息。
struct Ticket {
    ticket: String,
    data_plane: String,
    /// 数据面 TLS 证书指纹（空表示服务端未启用 TLS）。
    tls_sha256: String,
}

/// 向中继控制面申请隧道票据。
async fn request_ticket(
    auth: &RelayAuth,
    node: &NodeConfig,
    deadline: tokio::time::Instant,
) -> Result<Ticket> {
    let scheme = if auth.scheme == "https" {
        "https"
    } else {
        "http"
    };
    let url = format!("{scheme}://{}:{}/relay/tickets", node.server, node.port);
    let mut body = String::from("{\"target\":\"*\"");
    if let Some(agent_id) = &auth.agent_id {
        body.push_str(&format!(",\"agent_id\":\"{}\"", agent_id));
    }
    body.push('}');
    let mut headers: Vec<(&str, &str)> = vec![
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
    ];
    if let Some(token) = &auth.api_token {
        headers.push(("Authorization", token));
    }
    let options = RequestOptions {
        method: "POST",
        headers: &headers,
        body: body.as_bytes(),
        max_body: MAX_RESPONSE,
    };
    let response = match tokio::time::timeout_at(
        deadline,
        http_client::request(&url, options, Duration::from_secs(10)),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(Error::Timeout.context("relay ticket request")),
    };
    if response.status != 200 {
        return Err(Error::protocol(format!(
            "relay ticket request failed with HTTP {}",
            response.status
        )));
    }
    let text = response.body_text()?;
    let value = Value::parse(&text)
        .map_err(|error| Error::protocol(format!("invalid relay ticket response: {error}")))?;
    let ticket = value
        .get("ticket")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::protocol("relay ticket response missing 'ticket'"))?
        .to_string();
    let data_plane = value
        .get("relay")
        .and_then(|relay| relay.get("url"))
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::protocol("relay ticket response missing 'relay.url'"))?
        .to_string();
    let tls_sha256 = value
        .get("relay")
        .and_then(|relay| relay.get("tls_sha256"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok(Ticket {
        ticket,
        data_plane,
        tls_sha256,
    })
}

/// 目标地址文本（`host:port`）。
fn format_target(address: &Address, port: u16) -> String {
    match address {
        Address::Domain(domain) => format!("{domain}:{port}"),
        Address::Ip(ip) => {
            if ip.to_string().contains(':') {
                format!("[{ip}]:{port}")
            } else {
                format!("{ip}:{port}")
            }
        }
    }
}

/// 读取一行（以 `\n` 结束），最多 4 KiB。
async fn read_line<S>(stream: &mut S, deadline: tokio::time::Instant) -> Result<String>
where
    S: AsyncRead + Unpin,
{
    let mut line: Vec<u8> = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let read = match tokio::time::timeout_at(deadline, stream.read(&mut byte)).await {
            Ok(Ok(count)) => count,
            Ok(Err(error)) => return Err(Error::Io(error).context("relay reply read")),
            Err(_) => return Err(Error::Timeout.context("relay reply read")),
        };
        if read == 0 {
            return Err(Error::protocol(
                "relay closed the connection before replying",
            ));
        }
        if byte[0] == b'\n' {
            return Ok(String::from_utf8_lossy(&line).to_string());
        }
        line.push(byte[0]);
        if line.len() > 4096 {
            return Err(Error::protocol("relay reply line is too long"));
        }
    }
}

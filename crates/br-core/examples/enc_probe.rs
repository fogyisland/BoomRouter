//! 经指定 VLESS 节点连续发起多次 HTTP 请求，用于验证 VLESS Encryption（含 0-RTT 票据复用）。
//!
//! 用法：
//! `cargo run -p br-core --example enc_probe -- <vless-uri> [target_host] [target_port] [count] [pause_secs]`

use std::time::{Duration, Instant};

use br_core::config::NodeConfig;
use br_core::error::{Context, Error};
use br_core::outbound;
use br_core::protocol::address::Address;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let uri = args.next().ok_or(
        "usage: enc_probe <vless-uri> [target_host] [target_port] [count] [pause_secs]",
    )?;
    let target_host = args.next().unwrap_or_else(|| "127.0.0.1".to_string());
    let target_port: u16 = args
        .next()
        .unwrap_or_else(|| "28080".to_string())
        .parse()?;
    let count: usize = args.next().unwrap_or_else(|| "2".to_string()).parse()?;
    let pause_secs: u64 = args.next().unwrap_or_else(|| "0".to_string()).parse()?;

    let node = NodeConfig::parse_uri(&uri)?;
    let address = Address::parse(&target_host)?;

    for index in 0..count {
        if index > 0 && pause_secs > 0 {
            tokio::time::sleep(Duration::from_secs(pause_secs)).await;
        }
        let started = Instant::now();
        match probe(&node, &address, target_port).await {
            Ok(bytes) => println!(
                "connection {}: ok, {} bytes, {} ms",
                index + 1,
                bytes,
                started.elapsed().as_millis()
            ),
            Err(error) => println!(
                "connection {}: error: {} ({} ms)",
                index + 1,
                error,
                started.elapsed().as_millis()
            ),
        }
    }
    Ok(())
}

async fn probe(node: &NodeConfig, address: &Address, port: u16) -> Result<usize, Error> {
    let started = std::time::Instant::now();
    let mut stream = outbound::connect(node, address, port, Duration::from_secs(8)).await?;
    eprintln!("  connected at {:?}", started.elapsed());
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    stream
        .write_all(request)
        .await
        .context("probe request write")?;
    stream.flush().await.context("probe request flush")?;
    let mut response = Vec::new();
    let mut first_byte = std::time::Duration::ZERO;
    let mut chunk = [0u8; 8192];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(8), stream.read(&mut chunk))
            .await
            .map_err(|_| Error::timeout().context("probe response read"))?
            .context("probe response read")?;
        if read == 0 {
            break;
        }
        if first_byte.is_zero() {
            first_byte = started.elapsed();
        }
        response.extend_from_slice(&chunk[..read]);
    }
    eprintln!("  first byte at {first_byte:?}, total {:?}", started.elapsed());
    Ok(response.len())
}

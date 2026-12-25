//! TLS 客户端连通性自检。
//!
//! 用法：`cargo run --example tls_probe -- <host> [port] [path] [--insecure] [--http1]`
//!
//! 连接目标主机，发送一个 HTTP/1.1 GET 请求，打印握手信息与响应头部。
//! 用于验证自研 TLS 1.3 客户端对真实站点的兼容性。

use std::env;
use std::process::ExitCode;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tls_probe failed: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let positional: Vec<&String> = args.iter().filter(|arg| !arg.starts_with("--")).collect();
    let host = positional
        .first()
        .map(|value| value.as_str())
        .unwrap_or("www.bing.com")
        .to_string();
    let port: u16 = match positional.get(1) {
        Some(value) => value.parse()?,
        None => 443,
    };
    let path = positional
        .get(2)
        .map(|value| value.as_str())
        .unwrap_or("/")
        .to_string();
    let insecure = args.iter().any(|arg| arg == "--insecure");
    let http1_only = args.iter().any(|arg| arg == "--http1");

    let started = std::time::Instant::now();
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let mut config = br_core::tls::TlsConfig::new(host.clone());
    if insecure {
        config = config.insecure();
    }
    if http1_only {
        config = config.with_alpn(vec!["http/1.1".to_string()]);
    }
    let mut tls = br_core::tls::connect(tcp, &config).await?;
    println!(
        "handshake ok in {:?}: cipher={:#06x} alpn={:?} certificates={}",
        started.elapsed(),
        tls.info().cipher_suite,
        tls.info().alpn,
        tls.info().peer_certificates.len()
    );

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: booming-router-probe/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).await?;
    tls.flush().await?;

    let mut response = Vec::with_capacity(8192);
    tls.read_to_end(&mut response).await?;
    let head_len = response.len().min(600);
    println!(
        "response: {} bytes\n{}",
        response.len(),
        String::from_utf8_lossy(&response[..head_len])
    );
    Ok(())
}

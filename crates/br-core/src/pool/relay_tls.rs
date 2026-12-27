//! 数据面 TLS 客户端：按服务端证书指纹（SHA-256）pin 建立加密连接。
//!
//! 中继使用自签证书，客户端不做 CA 校验，而是比对控制面下发的
//! `tls_sha256`（证书 DER 的 SHA-256 十六进制）。指纹缺失时回退明文，
//! 以兼容尚未升级 TLS 的旧中继。

use std::sync::Arc;

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::crypto::sha256;
use crate::error::{Error, Result};

/// 数据面连接：明文（旧中继）或按指纹 pin 的 TLS。
#[derive(Debug)]
pub enum TunnelStream {
    /// 明文 TCP（服务端未启用 TLS 或未下发指纹）
    Plain(TcpStream),
    /// TLS 连接（Box 化避免枚举体积过大）
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl TunnelStream {
    /// 尽力开启 TCP_NODELAY（明文与 TLS 均作用于底层 socket）。
    pub fn set_nodelay(&self, enabled: bool) {
        let result = match self {
            TunnelStream::Plain(stream) => stream.set_nodelay(enabled),
            TunnelStream::Tls(stream) => stream.get_ref().0.set_nodelay(enabled),
        };
        if let Err(error) = result {
            crate::warn!("set nodelay failed: {error}");
        }
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            TunnelStream::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            TunnelStream::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            TunnelStream::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, data),
            TunnelStream::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_write(cx, data),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            TunnelStream::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            TunnelStream::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            TunnelStream::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            TunnelStream::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// 连接数据面地址：`fingerprint` 为 `Some` 时建立 pin 指纹的 TLS，否则明文。
pub async fn connect(address: &str, fingerprint: Option<&str>) -> Result<TunnelStream> {
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| Error::Io(error).context("relay data plane connect"))?;
    let _ = stream.set_nodelay(true);
    let Some(fingerprint) = fingerprint.filter(|text| !text.trim().is_empty()) else {
        return Ok(TunnelStream::Plain(stream));
    };
    let config = pinned_client_config(fingerprint.trim())?;
    let connector = TlsConnector::from(config);
    // 服务端是自签证书，证书合法性由指纹 pin 保证；SNI 仅满足握手格式要求。
    let server_name = ServerName::try_from("BOOMRouter-relay".to_string())
        .map_err(|error| Error::protocol(format!("invalid tls server name: {error}")))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| Error::protocol(format!("relay data plane tls handshake: {error}")))?;
    Ok(TunnelStream::Tls(Box::new(tls)))
}

/// 构造按指纹 pin 证书的客户端 TLS 配置。
fn pinned_client_config(fingerprint: &str) -> Result<Arc<rustls::ClientConfig>> {
    #[allow(deprecated)] // ring provider 无后量子算法，但按指纹 pin 的隧道场景无需 PQ。
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(FingerprintVerifier {
        expected: normalize_fingerprint(fingerprint)?,
        algs: provider.signature_verification_algorithms,
    });
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::protocol(format!("tls protocol versions: {error}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// 归一化指纹（去掉分隔符并转小写）。
fn normalize_fingerprint(fingerprint: &str) -> Result<String> {
    let cleaned: String = fingerprint
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .flat_map(|c| c.to_lowercase())
        .collect();
    if cleaned.len() != 64 {
        return Err(Error::config(format!(
            "tls fingerprint must be 64 hex chars (sha-256), got {cleaned:?}"
        )));
    }
    Ok(cleaned)
}

/// 只信任证书 DER 摘要与指纹一致的服务端（自签证书 pin）。
#[derive(Debug)]
struct FingerprintVerifier {
    expected: String,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = sha256::hex(end_entity.as_ref());
        if digest == self.expected {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::Other(rustls::OtherError(Arc::new(
                std::io::Error::other(format!(
                    "relay certificate fingerprint mismatch: got {digest}"
                )),
            ))))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::Other(rustls::OtherError(Arc::new(
            std::io::Error::other("tls 1.2 is not enabled for the relay data plane"),
        ))))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // 测试内 ring provider 同上：指纹 pin 场景无需后量子算法。

    use super::*;
    use rustls::client::danger::ServerCertVerifier;

    #[test]
    fn fingerprint_verifier_accepts_matching_digest() {
        let cert = rustls_pki_types::CertificateDer::from(vec![0x30u8, 0x01, 0x02, 0x03]);
        let fingerprint = sha256::hex(cert.as_ref());
        let verifier = FingerprintVerifier {
            expected: normalize_fingerprint(&fingerprint).unwrap(),
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        };
        let result = verifier.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from("BOOMRouter-relay".to_string()).unwrap(),
            &[],
            rustls_pki_types::UnixTime::now(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn fingerprint_verifier_rejects_mismatched_digest() {
        let cert = rustls_pki_types::CertificateDer::from(vec![0x30u8, 0x01, 0x02, 0x03]);
        let verifier = FingerprintVerifier {
            expected: normalize_fingerprint(&"ab".repeat(32)).unwrap(),
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        };
        let result = verifier.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from("BOOMRouter-relay".to_string()).unwrap(),
            &[],
            rustls_pki_types::UnixTime::now(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn fingerprint_normalization_rejects_wrong_lengths() {
        assert!(normalize_fingerprint(&"ab".repeat(31)).is_err());
        assert!(normalize_fingerprint(&"ab".repeat(33)).is_err());
        // 冒号分隔的标准表示（64 个 hex + 32 个冒号）应当被接受。
        let colon = "aa:bb".repeat(16);
        assert_eq!(normalize_fingerprint(&colon).unwrap().len(), 64);
        // 分隔符位置不影响结果（过滤所有非 hex 字符）。
        assert_eq!(
            normalize_fingerprint(&format!("{}:{}", "ab".repeat(16), "cd".repeat(16)))
                .unwrap()
                .len(),
            64
        );
    }
}

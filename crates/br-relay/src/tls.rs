//! 数据面 TLS：自签证书的生成、持久化与加载。
//!
//! 证书在首次启动时生成（ECDSA P-256 自签），DER 形式持久化到 relay.db 的
//! `tls_identity` 表，重启后复用同一张证书，客户端按 SHA-256 指纹 pin。
//! 指纹经控制面（注册/心跳响应与 `/relay/tickets`）下发给两端。

use std::path::Path;
use std::sync::Arc;

use br_core::error::{Error, Result};
use br_core::crypto::sha256;
use tokio_rustls::TlsAcceptor;

/// 自签证书（DER）与指纹。
pub struct RelayTls {
    /// TLS 接受器
    pub acceptor: Arc<TlsAcceptor>,
    /// 证书 DER 的 SHA-256 十六进制（小写，64 字符）
    pub fingerprint: String,
}

/// 加载（或首次生成）自签证书并构建 TLS 接受器。
///
/// `db_path` 为 `None` 时生成一次性证书（不持久化，重启后指纹变化）。
pub fn load_or_create(db_path: Option<&Path>) -> Result<RelayTls> {
    let (cert_der, key_der) = match db_path {
        Some(path) => load_or_create_persisted(path)?,
        None => generate_identity()?,
    };
    build_identity(&cert_der, &key_der)
}

/// 从 relay.db 加载证书；不存在时生成并写入。
fn load_or_create_persisted(path: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let connection = rusqlite::Connection::open(path)
        .map_err(|error| Error::Storage(format!("open relay db for tls identity: {error}")))?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS tls_identity (\
             id INTEGER PRIMARY KEY CHECK(id = 1),\
             cert_der BLOB NOT NULL,\
             key_der BLOB NOT NULL)",
        )
        .map_err(|error| Error::Storage(format!("create tls_identity table: {error}")))?;
    let existing: Option<(Vec<u8>, Vec<u8>)> = connection
        .query_row(
            "SELECT cert_der, key_der FROM tls_identity WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map(Some)
        .or_else(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })
        .map_err(|error| Error::Storage(format!("load tls identity: {error}")))?;
    if let Some(identity) = existing {
        // 已有证书损坏（例如手工改库）时重新生成，避免服务无法启动。
        if build_identity(&identity.0, &identity.1).is_ok() {
            return Ok(identity);
        }
        br_core::warn!("stored tls identity is unusable, regenerating");
    }
    let identity = generate_identity()?;
    connection
        .execute(
            "INSERT INTO tls_identity (id, cert_der, key_der) VALUES (1, ?1, ?2) \
             ON CONFLICT(id) DO UPDATE SET cert_der = ?1, key_der = ?2",
            rusqlite::params![identity.0, identity.1],
        )
        .map_err(|error| Error::Storage(format!("persist tls identity: {error}")))?;
    Ok(identity)
}

/// 生成新的自签证书（ECDSA P-256，CN=BOOMRouter-relay）。
fn generate_identity() -> Result<(Vec<u8>, Vec<u8>)> {
    let key_pair = rcgen::KeyPair::generate()
        .map_err(|error| Error::Internal(format!("generate tls key pair: {error}")))?;
    let mut params = rcgen::CertificateParams::new(Vec::new())
        .map_err(|error| Error::Internal(format!("tls certificate params: {error}")))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "BOOMRouter-relay");
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("localhost".to_string().try_into().map_err(|_| {
            Error::Internal("tls san dns name".to_string())
        })?),
        rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])),
        rcgen::SanType::IpAddress(std::net::IpAddr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])),
    ];
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2126, 1, 1);
    let certificate = params
        .self_signed(&key_pair)
        .map_err(|error| Error::Internal(format!("self sign tls certificate: {error}")))?;
    Ok((
        certificate.der().to_vec(),
        key_pair.serialize_der().to_vec(),
    ))
}

/// 用证书与密钥 DER 构建 TLS 接受器并计算指纹。
fn build_identity(cert_der: &[u8], key_der: &[u8]) -> Result<RelayTls> {
    let certificate = rustls_pki_types::CertificateDer::from(cert_der.to_vec());
    let key = rustls_pki_types::PrivateKeyDer::try_from(key_der.to_vec())
        .map_err(|error| Error::Internal(format!("parse tls private key: {error}")))?;
    let provider = {
        #[allow(deprecated)] // ring provider 无后量子算法，但按指纹 pin 的隧道场景无需 PQ。
        rustls::crypto::ring::default_provider()
    };
    let provider = Arc::new(provider);
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::Internal(format!("tls protocol versions: {error}")))?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .map_err(|error| Error::Internal(format!("tls server certificate: {error}")))?;
    Ok(RelayTls {
        acceptor: Arc::new(TlsAcceptor::from(Arc::new(config))),
        fingerprint: sha256::hex(cert_der),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_rebuilds_identity() {
        let (cert, key) = generate_identity().unwrap();
        let tls = build_identity(&cert, &key).unwrap();
        assert_eq!(tls.fingerprint.len(), 64);
        assert!(tls.fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
        // 相同证书重建指纹一致。
        let again = build_identity(&cert, &key).unwrap();
        assert_eq!(again.fingerprint, tls.fingerprint);
    }

    #[test]
    fn persisted_identity_survives_restart() {
        let dir = std::env::temp_dir().join(format!("BOOMRouter-relay-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("relay.db");
        let first = load_or_create(Some(&db)).unwrap();
        let second = load_or_create(Some(&db)).unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

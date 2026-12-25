//! 证书解析与校验。
//!
//! - 最小 DER 解析：只取 SubjectPublicKeyInfo 与签名字段（REALITY 校验需要）
//! - REALITY：以 `HMAC-SHA512(auth_key, 公钥)` 比对证书签名字段
//! - 常规 TLS：证书链 + 主机名交给 `webpki`（Mozilla 根）
//! - CertificateVerify：按签名方案用 ring 校验

use ring::{hmac, signature};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use super::wire::ct_eq;
use crate::error::{Error, Result};

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

pub const SIG_ECDSA_P256_SHA256: u16 = 0x0403;
pub const SIG_ECDSA_P384_SHA384: u16 = 0x0503;
pub const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const SIG_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub const SIG_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
pub const SIG_ED25519: u16 = 0x0807;
pub const SIG_RSA_PSS_PSS_SHA256: u16 = 0x0809;
pub const SIG_RSA_PSS_PSS_SHA384: u16 = 0x080a;
pub const SIG_RSA_PSS_PSS_SHA512: u16 = 0x080b;

struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

/// 读取一个 DER TLV（定长形式），返回标签、值与剩余字节。
fn read_tlv(input: &[u8]) -> Result<Tlv<'_>> {
    if input.len() < 2 {
        return Err(Error::tls("x509: truncated DER element"));
    }
    let tag = input[0];
    let first = input[1];
    let (len, header_len) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(Error::tls("x509: unsupported DER length form"));
        }
        let mut len = 0usize;
        for byte in &input[2..2 + count] {
            len = (len << 8) | usize::from(*byte);
        }
        (len, 2 + count)
    };
    if input.len() < header_len + len {
        return Err(Error::tls("x509: DER element exceeds buffer"));
    }
    Ok(Tlv {
        tag,
        value: &input[header_len..header_len + len],
        rest: &input[header_len + len..],
    })
}

fn bit_string_content(value: &[u8]) -> Result<Vec<u8>> {
    match value.first() {
        Some(0) => Ok(value[1..].to_vec()),
        Some(_) => Err(Error::tls("x509: BIT STRING with unused bits")),
        None => Err(Error::tls("x509: empty BIT STRING")),
    }
}

/// 从 X.509 证书中取出的字段。
#[derive(Debug, Clone)]
pub struct CertificateFields {
    /// SubjectPublicKeyInfo.algorithm 的 OID
    pub algorithm_oid: Vec<u8>,
    /// EC 公钥的曲线 OID
    pub parameters_oid: Option<Vec<u8>>,
    /// SubjectPublicKeyInfo.subjectPublicKey 的内容
    pub public_key: Vec<u8>,
    /// 证书自身的签名字段
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyKind {
    Ed25519,
    Rsa,
    RsaPss,
    EcP256,
    EcP384,
    Unknown,
}

impl CertificateFields {
    pub fn key_kind(&self) -> PublicKeyKind {
        if self.algorithm_oid == OID_ED25519 {
            PublicKeyKind::Ed25519
        } else if self.algorithm_oid == OID_RSA_ENCRYPTION {
            PublicKeyKind::Rsa
        } else if self.algorithm_oid == OID_RSASSA_PSS {
            PublicKeyKind::RsaPss
        } else if self.algorithm_oid == OID_EC_PUBLIC_KEY {
            match self.parameters_oid.as_deref() {
                Some(OID_SECP256R1) => PublicKeyKind::EcP256,
                Some(OID_SECP384R1) => PublicKeyKind::EcP384,
                _ => PublicKeyKind::Unknown,
            }
        } else {
            PublicKeyKind::Unknown
        }
    }
}

/// 解析证书，取出公钥与签名字段。
///
/// SubjectPublicKeyInfo 的定位不依赖字段序号（v1 证书没有 version 字段），
/// 而是按结构识别：第一个"内容以 SEQUENCE 开头、且第二项为 BIT STRING"的 SEQUENCE。
pub fn parse_x509(der: &[u8]) -> Result<CertificateFields> {
    let certificate = read_tlv(der)?;
    if certificate.tag != 0x30 || !certificate.rest.is_empty() {
        return Err(Error::tls("x509: invalid certificate structure"));
    }
    let tbs = read_tlv(certificate.value)?;
    if tbs.tag != 0x30 {
        return Err(Error::tls("x509: invalid tbsCertificate"));
    }
    let signature_algorithm = read_tlv(tbs.rest)?;
    if signature_algorithm.tag != 0x30 {
        return Err(Error::tls("x509: invalid signatureAlgorithm"));
    }
    let signature_value = read_tlv(signature_algorithm.rest)?;
    if signature_value.tag != 0x03 || !signature_value.rest.is_empty() {
        return Err(Error::tls("x509: invalid signatureValue"));
    }
    let signature = bit_string_content(signature_value.value)?;

    let mut cursor = tbs.value;
    loop {
        if cursor.is_empty() {
            return Err(Error::tls("x509: subjectPublicKeyInfo not found"));
        }
        let node = read_tlv(cursor)?;
        cursor = node.rest;
        if node.tag != 0x30 || node.value.first() != Some(&0x30) {
            continue;
        }
        let algorithm = read_tlv(node.value)?;
        let key = read_tlv(algorithm.rest)?;
        if key.tag != 0x03 || !key.rest.is_empty() {
            continue;
        }
        let oid = read_tlv(algorithm.value)?;
        if oid.tag != 0x06 {
            continue;
        }
        let mut parameters_oid = None;
        if !oid.rest.is_empty() {
            let parameters = read_tlv(oid.rest)?;
            if parameters.tag == 0x06 {
                parameters_oid = Some(parameters.value.to_vec());
            }
        }
        return Ok(CertificateFields {
            algorithm_oid: oid.value.to_vec(),
            parameters_oid,
            public_key: bit_string_content(key.value)?,
            signature,
        });
    }
}

/// REALITY 校验：证书公钥是 Ed25519，且签名字段等于 `HMAC-SHA512(auth_key, 公钥)`。
///
/// 返回 `false` 表示这不是自家服务端签发的证书（可能是被转发到了真实站点）。
pub fn reality_certificate_matches(der: &[u8], auth_key: &[u8; 32]) -> Result<bool> {
    let fields = parse_x509(der)?;
    if fields.key_kind() != PublicKeyKind::Ed25519 || fields.public_key.len() != 32 {
        return Ok(false);
    }
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let tag = hmac::sign(&key, &fields.public_key);
    Ok(ct_eq(tag.as_ref(), &fields.signature))
}

/// 校验证书链与主机名（服务端证书 + 中间证书 + Mozilla 根）。
pub fn verify_chain(leaf: &[u8], intermediates: &[Vec<u8>], server_name: &str) -> Result<()> {
    let leaf_der = CertificateDer::from(leaf);
    let end_entity = webpki::EndEntityCert::try_from(&leaf_der)
        .map_err(|e| Error::tls(format!("certificate parse failed: {e}")))?;
    let intermediate_certs: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|cert| CertificateDer::from(&cert[..]))
        .collect();
    let name = ServerName::try_from(server_name)
        .map_err(|_| Error::tls(format!("invalid server name: {server_name}")))?;
    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            webpki_roots::TLS_SERVER_ROOTS,
            &intermediate_certs,
            UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| Error::tls(format!("certificate chain rejected: {e}")))?;
    end_entity
        .verify_is_valid_for_subject_name(&name)
        .map_err(|e| Error::tls(format!("certificate name mismatch: {e}")))?;
    Ok(())
}

/// 校验 TLS 1.3 CertificateVerify 的签名。
pub fn verify_certificate_verify(
    fields: &CertificateFields,
    scheme: u16,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<()> {
    let kind = fields.key_kind();
    let mismatch = || {
        Error::tls(format!(
            "certificate verify: signature scheme {scheme:#06x} does not match certificate key"
        ))
    };
    let algorithm: &'static dyn signature::VerificationAlgorithm = match scheme {
        SIG_ED25519 => {
            if kind != PublicKeyKind::Ed25519 {
                return Err(mismatch());
            }
            &signature::ED25519
        }
        SIG_ECDSA_P256_SHA256 => {
            if kind != PublicKeyKind::EcP256 {
                return Err(mismatch());
            }
            &signature::ECDSA_P256_SHA256_ASN1
        }
        SIG_ECDSA_P384_SHA384 => {
            if kind != PublicKeyKind::EcP384 {
                return Err(mismatch());
            }
            &signature::ECDSA_P384_SHA384_ASN1
        }
        SIG_RSA_PSS_RSAE_SHA256 => {
            if kind != PublicKeyKind::Rsa {
                return Err(mismatch());
            }
            &signature::RSA_PSS_2048_8192_SHA256
        }
        SIG_RSA_PSS_RSAE_SHA384 => {
            if kind != PublicKeyKind::Rsa {
                return Err(mismatch());
            }
            &signature::RSA_PSS_2048_8192_SHA384
        }
        SIG_RSA_PSS_RSAE_SHA512 => {
            if kind != PublicKeyKind::Rsa {
                return Err(mismatch());
            }
            &signature::RSA_PSS_2048_8192_SHA512
        }
        SIG_RSA_PSS_PSS_SHA256 => {
            if kind != PublicKeyKind::RsaPss {
                return Err(mismatch());
            }
            &signature::RSA_PSS_2048_8192_SHA256
        }
        SIG_RSA_PSS_PSS_SHA384 => {
            if kind != PublicKeyKind::RsaPss {
                return Err(mismatch());
            }
            &signature::RSA_PSS_2048_8192_SHA384
        }
        SIG_RSA_PSS_PSS_SHA512 => {
            if kind != PublicKeyKind::RsaPss {
                return Err(mismatch());
            }
            &signature::RSA_PSS_2048_8192_SHA512
        }
        other => {
            return Err(Error::tls(format!(
                "certificate verify: unsupported signature scheme {other:#06x}"
            )))
        }
    };
    signature::UnparsedPublicKey::new(algorithm, &fields.public_key)
        .verify(message, signature_bytes)
        .map_err(|_| Error::tls("certificate verify: invalid signature"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工拼一张最小证书：tbs 里放一个 SPKI，签名值任意。
    fn fake_certificate(algorithm: &[u8], parameters: Option<&[u8]>, key: &[u8], sig: &[u8]) -> Vec<u8> {
        fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if value.len() < 0x80 {
                out.push(value.len() as u8);
            } else {
                out.push(0x82);
                out.push((value.len() >> 8) as u8);
                out.push(value.len() as u8);
            }
            out.extend_from_slice(value);
            out
        }
        let mut algorithm_seq = tlv(0x06, algorithm);
        if let Some(parameters) = parameters {
            algorithm_seq.extend_from_slice(&tlv(0x06, parameters));
        }
        let mut spki_value = tlv(0x30, &algorithm_seq);
        let mut key_bits = vec![0x00];
        key_bits.extend_from_slice(key);
        spki_value.extend_from_slice(&tlv(0x03, &key_bits));

        let mut tbs_value = tlv(0x02, &[0x01]); // serialNumber
        tbs_value.extend_from_slice(&tlv(0x30, &tlv(0x06, OID_ED25519)));
        tbs_value.extend_from_slice(&tlv(0x30, &[])); // issuer
        tbs_value.extend_from_slice(&tlv(0x30, &[])); // validity
        tbs_value.extend_from_slice(&tlv(0x30, &[])); // subject
        tbs_value.extend_from_slice(&tlv(0x30, &spki_value));

        let mut certificate_value = tlv(0x30, &tbs_value);
        certificate_value.extend_from_slice(&tlv(0x30, &tlv(0x06, OID_ED25519)));
        let mut signature_bits = vec![0x00];
        signature_bits.extend_from_slice(sig);
        certificate_value.extend_from_slice(&tlv(0x03, &signature_bits));
        tlv(0x30, &certificate_value)
    }

    #[test]
    fn parses_ed25519_certificate() {
        let key = [0x11u8; 32];
        let sig = [0x22u8; 64];
        let der = fake_certificate(OID_ED25519, None, &key, &sig);
        let fields = parse_x509(&der).unwrap();
        assert_eq!(fields.key_kind(), PublicKeyKind::Ed25519);
        assert_eq!(fields.public_key, key);
        assert_eq!(fields.signature, sig);
    }

    #[test]
    fn parses_ec_certificate_with_curve() {
        let point = [0x04u8; 65];
        let der = fake_certificate(OID_EC_PUBLIC_KEY, Some(OID_SECP256R1), &point, &[0x33u8; 64]);
        let fields = parse_x509(&der).unwrap();
        assert_eq!(fields.key_kind(), PublicKeyKind::EcP256);
        assert_eq!(fields.public_key, point);
    }

    #[test]
    fn reality_check_accepts_matching_signature() {
        let auth_key = [0x55u8; 32];
        let key = [0x11u8; 32];
        let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &auth_key), &key);
        let der = fake_certificate(OID_ED25519, None, &key, mac.as_ref());
        assert!(reality_certificate_matches(&der, &auth_key).unwrap());

        let other = fake_certificate(OID_ED25519, None, &key, &[0u8; 64]);
        assert!(!reality_certificate_matches(&other, &auth_key).unwrap());

        let rsa = fake_certificate(OID_RSA_ENCRYPTION, None, &[0x01, 0x02], mac.as_ref());
        assert!(!reality_certificate_matches(&rsa, &auth_key).unwrap());
    }

    #[test]
    fn rejects_truncated_der() {
        let der = fake_certificate(OID_ED25519, None, &[0x11u8; 32], &[0x22u8; 64]);
        assert!(parse_x509(&der[..der.len() - 5]).is_err());
        assert!(parse_x509(&[]).is_err());
    }
}

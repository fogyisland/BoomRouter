//! VMess 链接解析与生成。
//!
//! VMess 链接是 Base64 编码的 JSON（v2rayN / Xray 通用格式）：
//!
//! ```json
//! {"v":"2","ps":"香港-01","add":"example.com","port":"443","id":"uuid","aid":"0",
//!  "scy":"auto","net":"tcp","type":"none","host":"","path":"","tls":"tls","sni":"a.com"}
//! ```

use base64::Engine;

use crate::error::{Error, Result};
use crate::json::Value;
use crate::protocol::vless::parse_uuid;

use super::params::{normalize_fingerprint, Params, Security, Transport};
use super::uri::{percent_decode, percent_encode, preview};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// 解析 `vmess://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let trimmed = uri.trim();
    let payload = trimmed
        .strip_prefix("vmess://")
        .ok_or_else(|| Error::config(format!("not a vmess:// link: {}", preview(uri))))?;
    let payload = payload.split('#').next().unwrap_or(payload);
    let json = decode_base64_text(payload)?;
    let value = Value::parse(&json).map_err(|error| {
        Error::config(format!("invalid vmess link payload: {error}"))
    })?;

    let server = string_field(&value, "add")
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::config("vmess link requires 'add'"))?;
    let port_text = value
        .get("port")
        .and_then(|item| match item {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(format!("{number}")),
            _ => None,
        })
        .ok_or_else(|| Error::config("vmess link requires 'port'"))?;
    let port: u16 = port_text
        .parse()
        .map_err(|_| Error::config(format!("invalid vmess port {port_text:?}")))?;
    let uuid_text = string_field(&value, "id")
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::config("vmess link requires 'id'"))?;
    let uuid = parse_uuid(&uuid_text)?;
    let alter_id: u16 = value
        .get("aid")
        .and_then(|item| match item {
            Value::String(text) => text.parse::<u16>().ok(),
            Value::Number(number) => Some(*number as u16),
            _ => None,
        })
        .unwrap_or(0);

    let security_name = value
        .get("scy")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .to_ascii_lowercase();
    let vmess_security = match security_name.as_str() {
        "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero" => security_name.clone(),
        other => {
            return Err(Error::unsupported(format!(
                "vmess security {other:?} is not supported"
            )))
        }
    };

    let net = value
        .get("net")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let host = value
        .get("host")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string());
    let path = value
        .get("path")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string());
    let tls = value
        .get("tls")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let sni = value
        .get("sni")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string());
    let alpn = value
        .get("alpn")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(|text| {
            text.split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect::<Vec<String>>()
        });
    let fingerprint = value
        .get("fp")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string());

    // 用统一的参数构造器复用传输层与安全层逻辑。
    let mut query = Vec::new();
    query.push(format!("type={net}"));
    if let Some(path) = &path {
        query.push(format!("path={}", percent_encode(path)));
    }
    if let Some(host) = &host {
        query.push(format!("host={}", percent_encode(host)));
    }
    if !tls.is_empty() {
        query.push(format!("security={tls}"));
    }
    if let Some(sni) = &sni {
        query.push(format!("sni={}", percent_encode(sni)));
    }
    if let Some(alpn) = &alpn {
        query.push(format!("alpn={}", percent_encode(&alpn.join(","))));
    }
    if let Some(fingerprint) = &fingerprint {
        query.push(format!("fp={}", percent_encode(fingerprint)));
    }
    let params = Params::parse(Some(&query.join("&")))?;
    let transport = params.build_transport(&server)?;
    let security = match params.security.as_deref() {
        Some("reality") => {
            return Err(Error::unsupported(
                "vmess does not support the reality security layer",
            ))
        }
        _ => params.build_security(&server)?,
    };

    let name = value
        .get("ps")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Vmess,
        auth: ProtocolAuth::Vmess {
            uuid,
            alter_id,
            security: vmess_security,
        },
        transport,
        security,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 还原为 `vmess://` 链接（Base64 JSON）。
pub fn to_uri(node: &NodeConfig) -> String {
    let ProtocolAuth::Vmess {
        uuid,
        alter_id,
        security,
    } = &node.auth
    else {
        return String::new();
    };
    let uuid_text = crate::protocol::vless::format_uuid(uuid);
    let mut json = String::from("{");
    json.push_str("\"v\":\"2\",");
    json.push_str(&format!(
        "\"ps\":{},",
        crate::json::string(&node.name)
    ));
    json.push_str(&format!("\"add\":{},", crate::json::string(&node.server)));
    json.push_str(&format!("\"port\":\"{}\",", node.port));
    json.push_str(&format!("\"id\":{},", crate::json::string(&uuid_text)));
    json.push_str(&format!("\"aid\":\"{alter_id}\","));
    json.push_str(&format!("\"scy\":{},", crate::json::string(security)));
    json.push_str(&format!("\"net\":{},", crate::json::string(node.transport.as_str())));
    json.push_str("\"type\":\"none\",");
    let host = match &node.transport {
        Transport::Ws { host, .. }
        | Transport::HttpUpgrade { host, .. }
        | Transport::XHttp { host, .. } => host.clone().unwrap_or_default(),
        _ => String::new(),
    };
    json.push_str(&format!("\"host\":{},", crate::json::string(&host)));
    let path = match &node.transport {
        Transport::Ws { path, .. }
        | Transport::HttpUpgrade { path, .. }
        | Transport::XHttp { path, .. } => path.clone(),
        _ => String::new(),
    };
    json.push_str(&format!("\"path\":{},", crate::json::string(&path)));
    let tls = match &node.security {
        Security::None => "none".to_string(),
        Security::Tls { .. } => "tls".to_string(),
        Security::Reality { .. } => "reality".to_string(),
        Security::ShadowTls { .. } => "shadowtls".to_string(),
    };
    json.push_str(&format!("\"tls\":{},", crate::json::string(&tls)));
    let sni = match &node.security {
        Security::Tls { sni, .. } | Security::Reality { sni, .. } | Security::ShadowTls { sni, .. } => sni.clone(),
        Security::None => String::new(),
    };
    json.push_str(&format!("\"sni\":{}", crate::json::string(&sni)));
    json.push('}');

    let payload = base64::engine::general_purpose::STANDARD.encode(json);
    format!("vmess://{payload}")
}

/// 读取字符串字段。
fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(|text| percent_decode(text).unwrap_or_else(|_| text.to_string()))
}

/// Base64 解码（标准与 URL 安全字符集）。
fn decode_base64_text(text: &str) -> Result<String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let engines: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Ok(text);
            }
        }
    }
    Err(Error::config(format!(
        "vmess link payload is not valid base64: {}",
        preview(text)
    )))
}

/// 归一化指纹（供外部复用）。
pub fn fingerprint_of(value: Option<&str>) -> Result<String> {
    normalize_fingerprint(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_base64_json_link() {
        let json = r#"{"v":"2","ps":"香港-01","add":"example.com","port":"443","id":"01020304-0506-0708-090a-0b0c0d0e0f10","aid":"0","scy":"auto","net":"ws","path":"/ws","host":"cdn.com","tls":"tls","sni":"sni.com"}"#;
        let payload = base64::engine::general_purpose::STANDARD.encode(json);
        let uri = format!("vmess://{payload}");
        let node = parse(&uri).unwrap();
        assert_eq!(node.name, "香港-01");
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 443);
        assert!(matches!(node.transport, Transport::Ws { .. }));
        assert!(matches!(node.security, Security::Tls { .. }));
        let reparsed = parse(&to_uri(&node)).unwrap_or_else(|e| panic!("round-trip failed: {e}; uri={}", to_uri(&node)));
        assert_eq!(reparsed.name, node.name);
        assert_eq!(reparsed.server, node.server);
        assert_eq!(reparsed.port, node.port);
    }

    #[test]
    fn rejects_broken_payload() {
        assert!(parse("vmess://not-base64!!").is_err());
    }
}

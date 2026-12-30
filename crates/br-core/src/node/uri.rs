//! 节点链接（URI）解析与生成的公共工具。
//!
//! 各协议的链接形态差异很大（`ss://` 有 SIP002 与旧版两种，VMess 是 Base64 JSON），
//! 这里统一提供：百分号编解码、`host:port` 解析、URI 结构拆分、查询参数遍历。

use crate::error::{Error, Result};

/// 百分号解码（遵循 RFC 3986：`+` 是普通字符，空白只以 `%20` 形式出现）。
///
/// 不要把 `+` 当成空格：base64 密钥（WireGuard / AEAD 预共享密钥等）里的 `+`
/// 被替换成空格会导致密钥解析失败或连接到错误密码。
pub fn percent_decode(text: &str) -> Result<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(Error::config(format!(
                        "invalid percent encoding in {text:?}: truncated escape"
                    )));
                }
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .map_err(|_| Error::config(format!("invalid percent encoding in {text:?}")))?;
                let value = u8::from_str_radix(hex, 16).map_err(|_| {
                    Error::config(format!("invalid percent encoding in {text:?}: {hex:?}"))
                })?;
                out.push(value);
                index += 3;
            }
            other => {
                out.push(other);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Error::config(format!("invalid UTF-8 in {text:?}")))
}

/// 百分号编码（保留 RFC 3986 的 unreserved 字符）。
pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// 解析 `host:port` / `[ipv6]:port`。
pub fn parse_host_port(text: &str) -> Result<(String, u16)> {
    let (host, port_text) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::config(format!("invalid host {text:?}: missing ']'")))?;
        let port_text = tail
            .strip_prefix(':')
            .ok_or_else(|| Error::config(format!("invalid host {text:?}: missing port")))?;
        (host.to_string(), port_text)
    } else {
        let (host, port_text) = text
            .rsplit_once(':')
            .ok_or_else(|| Error::config(format!("invalid host {text:?}: missing port")))?;
        if host.contains(':') {
            return Err(Error::config(format!(
                "invalid host {text:?}: IPv6 address must be wrapped in []"
            )));
        }
        (host.to_string(), port_text)
    };
    if host.is_empty() {
        return Err(Error::config(format!("invalid host {text:?}: empty host")));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| Error::config(format!("invalid port in {text:?}")))?;
    if port == 0 {
        return Err(Error::config(format!("invalid port in {text:?}: port 0")));
    }
    Ok((host, port))
}

/// 拆分后的 URI 结构。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UriParts {
    /// 协议名（小写，不含 `://`）。
    pub scheme: String,
    /// `user:password@` 部分（未做百分号解码）。
    pub userinfo: Option<String>,
    /// 主机名（IPv6 不含方括号）。
    pub host: String,
    /// 端口。
    pub port: Option<u16>,
    /// 路径（含前导 `/`）。
    pub path: String,
    /// 查询串（不含 `?`）。
    pub query: Option<String>,
    /// 片段（不含 `#`）。
    pub fragment: Option<String>,
}

impl UriParts {
    /// 按 `scheme://` 拆分 URI。
    ///
    /// `vmess://` 这类整体 Base64 的链接不走这里，由各协议自行解析。
    pub fn split(uri: &str) -> Result<UriParts> {
        let trimmed = uri.trim();
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| Error::config("invalid node link: missing '://'"))?;
        let scheme = scheme.to_ascii_lowercase();
        let (rest, fragment) = match rest.split_once('#') {
            Some((body, fragment)) => (body, Some(fragment.to_string())),
            None => (rest, None),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((body, query)) => (body, Some(query.to_string())),
            None => (rest, None),
        };
        let (authority, path) = match rest.find('/') {
            Some(position) => (&rest[..position], rest[position..].to_string()),
            None => (rest, String::new()),
        };
        let (userinfo, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(userinfo.to_string()), host_port),
            None => (None, authority),
        };
        let (host, port) = split_host_port(host_port)?;
        Ok(UriParts {
            scheme,
            userinfo,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    /// 解析查询串中的全部键值对（值做百分号解码）。
    pub fn query_pairs(&self) -> Result<Vec<(String, String)>> {
        parse_query(self.query.as_deref())
    }

    /// 取查询参数（大小写不敏感），空值视为 `None`。
    pub fn query_value(&self, key: &str) -> Result<Option<String>> {
        for (name, value) in self.query_pairs()? {
            if name.eq_ignore_ascii_case(key) {
                return Ok(if value.is_empty() { None } else { Some(value) });
            }
        }
        Ok(None)
    }

    /// 取片段（百分号解码后）。
    pub fn fragment_text(&self) -> Result<Option<String>> {
        match &self.fragment {
            Some(text) => Ok(Some(percent_decode(text)?)),
            None => Ok(None),
        }
    }
}

/// 拆分 `host[:port]`，端口缺失时返回 `None`。
fn split_host_port(text: &str) -> Result<(String, Option<u16>)> {
    if text.is_empty() {
        return Err(Error::config("invalid node link: missing host"));
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::config(format!("invalid host {text:?}: missing ']'")))?;
        let port = match tail.strip_prefix(':') {
            Some(port_text) => Some(
                port_text
                    .parse::<u16>()
                    .map_err(|_| Error::config(format!("invalid port in {text:?}")))?,
            ),
            None => None,
        };
        return Ok((host.to_string(), port));
    }
    match text.rsplit_once(':') {
        Some((host, port_text)) => {
            let port = port_text
                .parse::<u16>()
                .map_err(|_| Error::config(format!("invalid port in {text:?}")))?;
            Ok((host.to_string(), Some(port)))
        }
        None => Ok((text.to_string(), None)),
    }
}

/// 解析查询串为键值对列表（值做百分号解码）。
pub fn parse_query(query: Option<&str>) -> Result<Vec<(String, String)>> {
    let Some(query) = query else {
        return Ok(Vec::new());
    };
    let mut pairs = Vec::new();
    for item in query.split('&') {
        if item.is_empty() {
            continue;
        }
        let (name, value) = match item.split_once('=') {
            Some((name, value)) => (name, value),
            None => (item, ""),
        };
        pairs.push((name.to_string(), percent_decode(value)?));
    }
    Ok(pairs)
}

/// 截断预览（错误信息用）。
pub fn preview(text: &str) -> String {
    let mut out: String = text.chars().take(48).collect();
    if text.chars().count() > 48 {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_regular_links() {
        let parts = UriParts::split("trojan://pass@example.com:443?type=ws&path=%2Fx#name").unwrap();
        assert_eq!(parts.scheme, "trojan");
        assert_eq!(parts.userinfo.as_deref(), Some("pass"));
        assert_eq!(parts.host, "example.com");
        assert_eq!(parts.port, Some(443));
        assert_eq!(parts.path, String::new());
        assert_eq!(parts.query_value("type").unwrap().as_deref(), Some("ws"));
        assert_eq!(parts.query_value("path").unwrap().as_deref(), Some("/x"));
        assert_eq!(parts.fragment_text().unwrap().as_deref(), Some("name"));
    }

    #[test]
    fn splits_ipv6_and_path() {
        let parts = UriParts::split("vless://uuid@[2001:db8::1]:8443/path?a=1").unwrap();
        assert_eq!(parts.host, "2001:db8::1");
        assert_eq!(parts.port, Some(8443));
        assert_eq!(parts.path, "/path");
    }

    #[test]
    fn rejects_malformed_links() {
        assert!(UriParts::split("example.com:443").is_err());
        assert!(UriParts::split("vless://").is_err());
    }

    #[test]
    fn percent_round_trip() {
        let text = "香港 01/ok+value";
        assert_eq!(percent_decode(&percent_encode(text)).unwrap(), text);
        // `+` 是普通字符（不能当空格），base64 密钥依赖这一点。
        assert_eq!(percent_decode("ab+cd").unwrap(), "ab+cd");
        assert!(percent_decode("%zz").is_err());
        assert!(percent_decode("%2").is_err());
    }
}

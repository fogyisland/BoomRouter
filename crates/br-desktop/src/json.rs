//! 极小 JSON 解析器：仅用于解析 daemon 控制接口返回的 JSON 快照。
//!
//! 支持完整的 JSON 语法（对象/数组/字符串/数字/布尔/null），
//! 字符串支持 `\uXXXX` 转义；解析深度有硬上限，防止恶意响应拖垮 UI。

/// 解析后的 JSON 值。对象用 `Vec<(String, Json)>` 保存以保持键顺序（快照字段很少）。
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

/// 解析深度上限。
const MAX_DEPTH: usize = 64;

impl Json {
    /// 解析 JSON 文本；要求整个输入都是合法 JSON（允许尾随空白）。
    pub fn parse(text: &str) -> Result<Json, String> {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        };
        parser.skip_ws();
        let value = parser.value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!(
                "unexpected trailing input at byte {}",
                parser.pos
            ));
        }
        Ok(value)
    }

    /// 取对象字段。
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(entries) => entries.iter().find(|(name, _)| name == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// 取对象字符串字段，字段缺失或类型不符返回 `None`。
    pub fn str_field(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Json::as_str)
    }

    /// 取对象数值字段。
    pub fn num_field(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(Json::as_f64)
    }

    /// 取对象布尔字段。
    pub fn bool_field(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(Json::as_bool)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while let Some(&byte) = self.bytes.get(self.pos) {
            if byte == b' ' || byte == b'\t' || byte == b'\n' || byte == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8, what: &str) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {what:?} at byte {}", self.pos))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        let result = match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(byte) if byte == b'-' || byte.is_ascii_digit() => self.number(),
            _ => Err(format!("unexpected byte at {}", self.pos)),
        };
        self.depth -= 1;
        result
    }

    fn literal(&mut self, text: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit()
                || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E')
            {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number encoding".to_string())?;
        text.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| format!("invalid number {text:?}"))
    }

    fn object(&mut self) -> Result<Json, String> {
        self.expect(b'{', "'{'")?;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.expect(b':', "':'")?;
            self.skip_ws();
            let value = self.value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        self.expect(b'[', "'['")?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"', "'\"'")?;
        // 以原始字节收集，最后统一校验 UTF-8：多字节字符不能按单字节转 char。
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| "unterminated string".to_string())?;
            self.pos += 1;
            match byte {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string());
                }
                b'\\' => {
                    let escape =
                        self.peek().ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    let decoded = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000C}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            for ch in self.unicode_escape()?.chars() {
                                out.extend_from_slice(ch.encode_utf8(&mut [0u8; 4]).as_bytes());
                            }
                            continue;
                        }
                        other => return Err(format!("invalid escape \\{}", other as char)),
                    };
                    out.push(decoded as u8);
                }
                _ => out.push(byte),
            }
        }
    }

    fn unicode_escape(&mut self) -> Result<String, String> {
        let code = self.hex4()?;
        if (0xD800..0xDC00).contains(&code) {
            // 高代理项：必须紧跟 \uXXXX 低代理项。
            if self.bytes[self.pos..].starts_with(b"\\u") {
                self.pos += 2;
                let low = self.hex4()?;
                let combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                return char::from_u32(combined)
                    .map(String::from)
                    .ok_or_else(|| "invalid surrogate pair".to_string());
            }
            return Err("lone high surrogate".to_string());
        }
        char::from_u32(code)
            .map(String::from)
            .ok_or_else(|| "invalid unicode escape".to_string())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated unicode escape".to_string());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid unicode escape".to_string())?;
        let code = u32::from_str_radix(text, 16).map_err(|_| "invalid unicode escape".to_string())?;
        self.pos += 4;
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_daemon_snapshot_shapes() {
        let value = Json::parse(
            r#"{"selected":null,"effective":"node-1","nodes":[{"name":"node-1","port":443,"latency_ms":120.5,"ok":true}]}"#,
        )
        .unwrap();
        assert_eq!(value.str_field("effective"), Some("node-1"));
        assert_eq!(value.get("selected"), Some(&Json::Null));
        let nodes = match value.get("nodes") {
            Some(Json::Arr(items)) => items,
            _ => panic!("nodes should be an array"),
        };
        assert_eq!(nodes[0].str_field("name"), Some("node-1"));
        assert_eq!(nodes[0].num_field("latency_ms"), Some(120.5));
        assert_eq!(nodes[0].bool_field("ok"), Some(true));
    }

    #[test]
    fn parses_escapes_and_unicode() {
        let value = Json::parse(r#""a\"b\\c\n中A""#).unwrap();
        assert_eq!(value.as_str(), Some("a\"b\\c\n中A"));
        let pair = Json::parse(r#""😀""#).unwrap();
        assert_eq!(pair.as_str(), Some("😀"));
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(Json::parse("{").is_err());
        assert!(Json::parse("{} trailing").is_err());
        assert!(Json::parse(r#"{"a":}"#).is_err());
        assert!(Json::parse(r#""\ud83d""#).is_err());
        assert!(Json::parse("123abc").is_err());
    }
}

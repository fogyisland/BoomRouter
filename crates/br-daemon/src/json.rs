//! 极简 JSON 输出辅助：只负责转义与拼装，不引入 serde。

/// 转义字符串内容（不含两侧引号）。
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out
}

/// 生成带引号的 JSON 字符串。
pub fn string(text: &str) -> String {
    format!("\"{}\"", escape(text))
}

/// 可选字符串：`Some` 输出 JSON 字符串，`None` 输出 `null`。
pub fn opt_string(value: Option<&str>) -> String {
    match value {
        Some(text) => string(text),
        None => "null".to_string(),
    }
}

/// 可选整数：`Some` 输出 JSON 数字，`None` 输出 `null`。
pub fn opt_number(value: Option<i64>) -> String {
    match value {
        Some(number) => number.to_string(),
        None => "null".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_quotes_backslashes_and_controls() {
        assert_eq!(escape("plain"), "plain");
        assert_eq!(escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(escape("line1\nline2\tend"), "line1\\nline2\\tend");
        assert_eq!(escape("\u{01}"), "\\u0001");
        assert_eq!(escape("中文"), "中文");
    }

    #[test]
    fn builds_quoted_and_optional_values() {
        assert_eq!(string("hi"), "\"hi\"");
        assert_eq!(opt_string(Some("x")), "\"x\"");
        assert_eq!(opt_string(None), "null");
        assert_eq!(opt_number(Some(42)), "42");
        assert_eq!(opt_number(None), "null");
    }
}

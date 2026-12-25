//! 极简 Clash YAML 子集解析器（手写，无第三方依赖，与 [`crate::json`] 同思路）。
//!
//! 只负责一件事：把 Clash / Clash Meta 配置里 `proxies:` 下的节点列表读出来，
//! 每个节点展开成「点号键路径 → 标量值」的扁平列表，例如：
//!
//! ```text
//! - name: 节点A
//!   type: vless
//!   reality-opts:
//!     public-key: xxx
//! ```
//!
//! 展开为 `[("name", "节点A"), ("type", "vless"), ("reality-opts.public-key", "xxx")]`。
//!
//! 支持的语法：`---` 文档头、整行注释、行尾 ` #` 注释、单/双引号标量、
//! 任意缩进的 `- ` 列表项与嵌套映射。不支持锚点、多行标量与行内流式集合
//! （Clash 节点定义用不到这些）；`proxies:` 之外的段落（dns / proxy-groups /
//! rules 等）一律忽略。
//!
//! 键路径的拼接规则：子键比父键缩进更深时拼接为 `父.子`；与父键同缩进或更浅时
//! 结束该前缀。空值键（`key:`）进入前缀栈，带值键（`key: value`）产生字段。

/// 一个节点的扁平字段：键路径（如 `reality-opts.public-key`）→ 标量值。
pub type ProxyEntry = Vec<(String, String)>;

/// 从 Clash YAML 文本里提取 `proxies:` 列表。
///
/// 文本里没有 `proxies:` 段时返回空列表；单个条目内的重复键以最后一次出现为准
/// （YAML 语义）。解析不会失败：格式异常的行按「尽力而为」跳过，交由调用方
/// 根据必需字段缺失的情况决定报错或跳过节点。
pub fn parse_proxies(text: &str) -> Vec<ProxyEntry> {
    let mut entries: Vec<ProxyEntry> = Vec::new();
    let mut in_proxies = false;
    // 前缀栈：(缩进, 键)。条目内的嵌套映射（reality-opts / ws-opts.headers 等）。
    let mut prefixes: Vec<(usize, String)> = Vec::new();

    for raw_line in text.lines() {
        let line = strip_comment(raw_line);
        let trimmed_start = line.len() - line.trim_start().len();
        let line = line.trim();
        if line.is_empty() || line == "---" {
            continue;
        }

        // 列表项：`- key: value` 或 `- 标量`（后者在 proxies 里没有意义，跳过）。
        if let Some(rest) = line.strip_prefix("- ") {
            if !in_proxies {
                continue;
            }
            prefixes.clear();
            entries.push(Vec::new());
            // 第一对键值直接记进新条目。
            if let Some((key, Some(value))) = split_key_value(rest) {
                if let Some(entry) = entries.last_mut() {
                    entry.push((key.to_string(), unquote(value)));
                }
            }
            continue;
        }

        let (key, value) = match split_key_value(line) {
            Some(pair) => pair,
            None => continue,
        };
        match value {
            None => {
                // 空值键：切换段落或进入嵌套前缀。
                if trimmed_start == 0 {
                    in_proxies = key == "proxies";
                    prefixes.clear();
                } else if in_proxies && !entries.is_empty() {
                    pop_deeper_prefixes(&mut prefixes, trimmed_start);
                    prefixes.push((trimmed_start, key.to_string()));
                }
            }
            Some(value) => {
                if trimmed_start == 0 {
                    // 顶层标量（port / mode 等）：结束 proxies 段。
                    in_proxies = false;
                    prefixes.clear();
                } else if in_proxies && !entries.is_empty() {
                    pop_deeper_prefixes(&mut prefixes, trimmed_start);
                    // 键路径 = 整条前缀链 + 当前键（如 ws-opts.headers.Host）。
                    let path = if prefixes.is_empty() {
                        key.to_string()
                    } else {
                        let chain: Vec<&str> = prefixes
                            .iter()
                            .map(|(_, parent)| parent.as_str())
                            .chain(std::iter::once(key))
                            .collect();
                        chain.join(".")
                    };
                    if let Some(entry) = entries.last_mut() {
                        entry.push((path, unquote(value)));
                    }
                }
            }
        }
    }
    entries
}

/// 去掉整行/行尾注释（` #` 之前的内容，引号内不处理——节点字段不含引号内 `#`）。
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => {
                // YAML 注释要求 `#` 在空白之后或位于行首。
                if index == 0 || bytes[index - 1].is_ascii_whitespace() {
                    return &line[..index];
                }
            }
            _ => {}
        }
    }
    line
}

/// 把 `key: value` / `key:` 拆成 `(键, Some(值) | None)`。
///
/// 值不存在或只有空白时返回 `None`；键里含空白或没有 `:` 的行是纯标量
/// （如 `- '*.lan'` 列表项），也返回 `None`。
fn split_key_value(line: &str) -> Option<(&str, Option<&str>)> {
    let (key, value) = line.split_once(':')?;
    let key = key.trim();
    if key.is_empty() || key.contains(' ') || key.contains('\t') {
        return None;
    }
    let value = value.trim();
    let value = if value.is_empty() { None } else { Some(value) };
    Some((key, value))
}

/// 弹出缩进 >= 当前缩进的前缀（同缩进表示上一个映射结束，更浅表示回到上层）。
fn pop_deeper_prefixes(prefixes: &mut Vec<(usize, String)>, indent: usize) {
    while prefixes.last().is_some_and(|(level, _)| *level >= indent) {
        prefixes.pop();
    }
}

/// 去掉成对的单引号 / 双引号。
fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_flat_fields_and_nested_paths() {
        let text = r#"---
port: 7890
proxies:
- name: 节点A
  type: vless
  server: 148.113.144.107
  port: 443
  reality-opts:
    public-key: abcDEF-_123
    short-id: 3c1acf45ef1c2b
  tls: true
- name: 节点B
  type: anytls
  password: secret
"#;
        let entries = parse_proxies(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(find(&entries[0], "name"), "节点A");
        assert_eq!(find(&entries[0], "reality-opts.public-key"), "abcDEF-_123");
        assert_eq!(find(&entries[0], "reality-opts.short-id"), "3c1acf45ef1c2b");
        assert_eq!(find(&entries[0], "tls"), "true");
        assert_eq!(find(&entries[1], "type"), "anytls");
        assert_eq!(find(&entries[1], "password"), "secret");
    }

    #[test]
    fn nested_map_ended_by_sibling_field() {
        // `headers:` 之后的同缩进字段不能挂在 headers. 前缀下。
        let text = r#"proxies:
- name: ws 节点
  type: vless
  ws-opts:
    path: /ws
    headers:
      Host: example.com
  skip-cert-verify: false
"#;
        let entries = parse_proxies(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(find(&entries[0], "ws-opts.path"), "/ws");
        assert_eq!(find(&entries[0], "ws-opts.headers.Host"), "example.com");
        assert_eq!(find(&entries[0], "skip-cert-verify"), "false");
        assert!(get(&entries[0], "ws-opts.headers.skip-cert-verify").is_none());
    }

    #[test]
    fn quotes_comments_and_sections_are_handled() {
        let text = r#"# 顶部注释
---
mode: Rule
proxies:
- name: '引号 名字'   # 行尾注释
  type: ss
  cipher: "aes-256-gcm"  # 双引号
  password: p#wd # 不是引号内的井号截断
dns:
  enable: true
  fake-ip-filter:
  - '*.lan'
proxy-groups:
- name: select 组
  type: select
"#;
        let entries = parse_proxies(text);
        // dns / proxy-groups 里的列表项不属于 proxies。
        assert_eq!(entries.len(), 1);
        assert_eq!(find(&entries[0], "name"), "引号 名字");
        assert_eq!(find(&entries[0], "cipher"), "aes-256-gcm");
        assert_eq!(find(&entries[0], "password"), "p#wd");
    }

    #[test]
    fn values_may_contain_colons_and_hash_outside_comment_rules() {
        let text = r#"proxies:
- name: HK:01
  server: host.example.com
  ws-opts:
    path: /path?ed=2048
"#;
        let entries = parse_proxies(text);
        assert_eq!(find(&entries[0], "name"), "HK:01");
        assert_eq!(find(&entries[0], "ws-opts.path"), "/path?ed=2048");
    }

    #[test]
    fn missing_proxies_section_returns_empty() {
        assert!(parse_proxies("listen: 0.0.0.0:1080\n").is_empty());
        assert!(parse_proxies("").is_empty());
    }

    /// 取字段值（测试断言用）。
    fn find<'a>(entry: &'a ProxyEntry, path: &str) -> &'a str {
        get(entry, path).expect("field must exist")
    }

    /// 取字段值。
    fn get<'a>(entry: &'a [(String, String)], path: &str) -> Option<&'a str> {
        entry
            .iter()
            .find(|(key, _)| key == path)
            .map(|(_, value)| value.as_str())
    }
}

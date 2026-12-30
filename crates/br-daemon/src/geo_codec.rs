//! GEO PAC 域名库压缩编解码（前缀编码 + 一阶规范 Huffman + 6-bit 字符流）。
//!
//! 目的：Chromium（Chrome / Edge）对 PAC 脚本有约 1 MiB 的大小上限，超过后整个
//! 脚本被拒绝，浏览器静默改走直连（系统代理显示已启用、实际完全不生效）。
//! 十万条中国域名直接拼成字符串约 1.36 MB，加上 IP 段表超过 1.5 MB，正好踩线；
//! 这里压缩到约 0.5 MB，整个 GEO 脚本约 0.7 MB。
//!
//! 编码格式（与 `geo.rs` 里的 JS 解码器一一对应，改动必须两边同步）：
//!
//! 1. 后缀列表去重、按字典序排序后做前缀编码：每条记录 = 与上一条的公共前缀
//!    长度 + 剩余字符。符号表 0..63：
//!    - 0..37：`CHARS` 中的字符（`-.0123456789abcdefghijklmnopqrstuvwxyz`）；
//!    - 38..62：公共前缀长度 0..24；
//!    - 63：转义，后面紧跟若干符号，累加得到前缀长度 `25 + …`（每个 63 记 63）。
//! 2. 符号流按「一阶上下文」做规范 Huffman：上下文 = 前一个符号（0..63），
//!    流首上下文固定为 64，共 65 张码表；码长上限 15（极端分布退回等长码），
//!    每张码表用 64 个十六进制字符序列化（每个符号的码长，0 表示不出现）。
//! 3. 码流按位打包成 6-bit 字符（`B64` 字符集）。
//!
//! 脚本注释与字符串全部使用纯 ASCII，避免浏览器按错误编码解析 PAC。

use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// 域名可用字符表（下标即符号编号，共 38 个）。
const CHARS: &[u8] = b"-.0123456789abcdefghijklmnopqrstuvwxyz";
/// 前缀长度直接编码上限：符号 38..62 表示前缀长度 0..24，63 为转义。
const PREFIX_DIRECT: usize = 25;
/// 符号总数（0..63）。
const SYMBOLS: usize = 64;
/// 上下文数：0..63 为前一个符号，64 为流首。
const CONTEXTS: usize = 65;
/// Huffman 最大码长（码表里用一位十六进制表示）。
const MAX_CODE_LEN: usize = 15;
/// 6-bit 字符集（与 JS 端一致；都不需要转义）。
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// 编码后的域名表（直接嵌进 PAC 脚本的三段数据）。
#[derive(Debug, Clone)]
pub struct EncodedDomainTable {
    /// 6-bit 字符流（Huffman 码流）。
    pub data: String,
    /// 65 张码表的十六进制码长串（长度 65 * 64）。
    pub tables: String,
    /// 符号总数（解码终止条件）。
    pub count: usize,
}

/// 把域名后缀列表编码为压缩表（输入会去重、排序）。
pub fn encode(suffixes: &[&str]) -> EncodedDomainTable {
    let mut sorted: Vec<&str> = suffixes.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let symbols = build_symbols(&sorted);
    let lengths = context_code_lengths(&symbols);
    let codes = canonical_codes(&lengths);
    let data = encode_bits(&symbols, &codes);
    let tables = serialize_tables(&lengths);
    EncodedDomainTable {
        data,
        tables,
        count: symbols.len(),
    }
}

/// 把排序后的后缀列表转成符号流（前缀长度码 + 剩余字符符号）。
fn build_symbols(entries: &[&str]) -> Vec<u8> {
    let mut symbols = Vec::with_capacity(entries.len() * 9);
    let mut previous = "";
    for entry in entries {
        let prefix = common_prefix_len(previous, entry);
        push_prefix(&mut symbols, prefix);
        for byte in &entry.as_bytes()[prefix..] {
            // 数据受控（纯小写 ASCII 字符集）；未知字节跳过，由测试兜底。
            if let Ok(symbol) = CHARS.binary_search(byte) {
                symbols.push(symbol as u8);
            }
        }
        previous = entry;
    }
    symbols
}

/// 两个字符串的公共前缀字节数。
fn common_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

/// 写入前缀长度码：< 25 直接一个符号；否则转义 63 + 余数（可多段）。
fn push_prefix(symbols: &mut Vec<u8>, prefix: usize) {
    if prefix < PREFIX_DIRECT {
        symbols.push((CHARS.len() + prefix) as u8);
        return;
    }
    let mut rest = prefix - PREFIX_DIRECT;
    loop {
        symbols.push((SYMBOLS - 1) as u8);
        if rest < SYMBOLS - 1 {
            symbols.push(rest as u8);
            return;
        }
        rest -= SYMBOLS - 1;
    }
}

/// 统计各上下文的下一符号频率并求每张码表的码长。
fn context_code_lengths(symbols: &[u8]) -> Vec<[u8; SYMBOLS]> {
    let mut frequencies = vec![[0u64; SYMBOLS]; CONTEXTS];
    let mut context = CONTEXTS - 1;
    for &symbol in symbols {
        frequencies[context][symbol as usize] += 1;
        context = symbol as usize;
    }
    frequencies
        .iter()
        .map(huffman_lengths)
        .collect()
}

/// 单张码表（某上下文）的 Huffman 码长；无符号返回全 0。
///
/// 码长上限 15：极端分布（斐波纳契式权重）超出上限时退回等长码
/// （码长 = ceil(log2(符号数)) ≤ 6），保证一定合法且可被 JS 端解码。
fn huffman_lengths(freq: &[u64; SYMBOLS]) -> [u8; SYMBOLS] {
    let mut lengths = [0u8; SYMBOLS];
    let present: Vec<usize> = (0..SYMBOLS).filter(|s| freq[*s] > 0).collect();
    if present.is_empty() {
        return lengths;
    }
    if present.len() == 1 {
        lengths[present[0]] = 1;
        return lengths;
    }
    // 堆元素：（权重, 最小符号, 符号集合）；权重与最小符号保证结果确定，
    // 避免同一输入在不同运行间产出不同码表（PAC 版本号依赖脚本内容稳定）。
    let mut heap: BinaryHeap<Reverse<(u64, usize, Vec<usize>)>> = BinaryHeap::new();
    for symbol in &present {
        heap.push(Reverse((freq[*symbol], *symbol, vec![*symbol])));
    }
    while heap.len() > 1 {
        let Reverse((weight_a, _, symbols_a)) = heap.pop().expect("heap has >= 2 nodes");
        let Reverse((weight_b, _, symbols_b)) = heap.pop().expect("heap has >= 2 nodes");
        let mut merged = symbols_a;
        merged.extend(symbols_b);
        for symbol in &merged {
            lengths[*symbol] += 1;
        }
        let min_symbol = merged.iter().copied().min().unwrap_or(0);
        heap.push(Reverse((weight_a + weight_b, min_symbol, merged)));
    }
    let deepest = lengths.iter().copied().max().unwrap_or(0);
    if usize::from(deepest) > MAX_CODE_LEN {
        let mut balanced = 0u8;
        while (1usize << balanced) < present.len() {
            balanced += 1;
        }
        lengths = [0u8; SYMBOLS];
        for symbol in present {
            lengths[symbol] = balanced;
        }
    }
    lengths
}

/// 为每张码表生成规范码字：按（码长升序, 符号升序）依次分配。
fn canonical_codes(lengths: &[[u8; SYMBOLS]]) -> Vec<[(u32, u8); SYMBOLS]> {
    lengths
        .iter()
        .map(|row| {
            let mut codes = [(0u32, 0u8); SYMBOLS];
            let mut ordered: Vec<(u8, usize)> = (0..SYMBOLS)
                .filter(|symbol| row[*symbol] > 0)
                .map(|symbol| (row[symbol], symbol))
                .collect();
            ordered.sort_unstable();
            let mut code = 0u32;
            let mut previous_len = 0u8;
            for (len, symbol) in ordered {
                code <<= u32::from(len - previous_len);
                codes[symbol] = (code, len);
                code += 1;
                previous_len = len;
            }
            codes
        })
        .collect()
}

/// 按符号流输出码字位，并打包成 6-bit 字符（高位在前，末尾补 0）。
fn encode_bits(symbols: &[u8], codes: &[[(u32, u8); SYMBOLS]]) -> String {
    let mut out = String::with_capacity(symbols.len());
    let mut context = CONTEXTS - 1;
    let mut accumulator = 0u32;
    let mut accumulator_bits = 0u8;
    for &symbol in symbols {
        let (code, len) = codes[context][symbol as usize];
        for shift in (0..len).rev() {
            accumulator = (accumulator << 1) | ((code >> shift) & 1);
            accumulator_bits += 1;
            if accumulator_bits == 6 {
                out.push(B64[accumulator as usize] as char);
                accumulator = 0;
                accumulator_bits = 0;
            }
        }
        context = symbol as usize;
    }
    if accumulator_bits > 0 {
        accumulator <<= 6 - accumulator_bits;
        out.push(B64[accumulator as usize] as char);
    }
    out
}

/// 把 65 张码表序列化为十六进制码长串（每符号一位）。
fn serialize_tables(lengths: &[[u8; SYMBOLS]]) -> String {
    let mut out = String::with_capacity(CONTEXTS * SYMBOLS);
    for row in lengths {
        for len in row {
            out.push(std::char::from_digit(u32::from(*len), 16).unwrap_or('0'));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用解码表（与 JS 端 `_cnTable` 等价）。
    struct DecodeTable {
        count: [u16; MAX_CODE_LEN + 1],
        first: [u32; MAX_CODE_LEN + 1],
        offset: [u16; MAX_CODE_LEN + 1],
        symbols: Vec<u8>,
    }

    /// 与 JS 端 `cnSuffixBlob` 等价的解码器。
    struct Decoder<'a> {
        data: &'a [u8],
        tables: &'a [u8],
        pos: usize,
        buffer: u32,
        bits: u8,
        cache: Vec<Option<DecodeTable>>,
    }

    impl<'a> Decoder<'a> {
        fn new(data: &'a str, tables: &'a str) -> Self {
            Decoder {
                data: data.as_bytes(),
                tables: tables.as_bytes(),
                pos: 0,
                buffer: 0,
                bits: 0,
                cache: (0..CONTEXTS).map(|_| None).collect(),
            }
        }

        fn hex_digit(byte: u8) -> u8 {
            match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => 0,
            }
        }

        fn read_bit(&mut self) -> u32 {
            if self.bits == 0 {
                let index = self
                    .data
                    .get(self.pos)
                    .and_then(|byte| B64.iter().position(|c| c == byte))
                    .unwrap_or(0);
                self.buffer = index as u32;
                self.pos += 1;
                self.bits = 6;
            }
            self.bits -= 1;
            (self.buffer >> self.bits) & 1
        }

        fn table(&mut self, context: usize) -> &DecodeTable {
            if self.cache[context].is_none() {
                let base = context * SYMBOLS;
                let mut lengths = [0u8; SYMBOLS];
                for (symbol, slot) in lengths.iter_mut().enumerate() {
                    *slot = self
                        .tables
                        .get(base + symbol)
                        .map(|byte| Self::hex_digit(*byte))
                        .unwrap_or(0);
                }
                let mut count = [0u16; MAX_CODE_LEN + 1];
                for len in lengths.iter().filter(|len| **len > 0) {
                    if usize::from(*len) <= MAX_CODE_LEN {
                        count[usize::from(*len)] += 1;
                    }
                }
                let mut first = [0u32; MAX_CODE_LEN + 1];
                let mut offset = [0u16; MAX_CODE_LEN + 1];
                let mut code = 0u32;
                let mut total = 0u16;
                for len in 1..=MAX_CODE_LEN {
                    first[len] = code;
                    offset[len] = total;
                    total += count[len];
                    code = (code + u32::from(count[len])) << 1;
                }
                let mut cursor = offset;
                let mut symbols = vec![0u8; usize::from(total)];
                for len in 1..=MAX_CODE_LEN {
                    for (symbol, symbol_len) in lengths.iter().enumerate() {
                        if usize::from(*symbol_len) == len {
                            symbols[usize::from(cursor[len])] = symbol as u8;
                            cursor[len] += 1;
                        }
                    }
                }
                self.cache[context] = Some(DecodeTable {
                    count,
                    first,
                    offset,
                    symbols,
                });
            }
            self.cache[context]
                .as_ref()
                .expect("decode table was just built")
        }

        fn decode_symbol(&mut self, context: usize) -> Option<u8> {
            // 先取表（&mut self），再读位（同样 &mut self）：分两段避免同时借用。
            if self.cache[context].is_none() {
                self.table(context);
            }
            let mut code = 0u32;
            for len in 1..=MAX_CODE_LEN {
                code = (code << 1) | self.read_bit();
                let table = self.cache[context].as_ref()?;
                let first = table.first[len];
                if code >= first {
                    let index = (code - first) as usize;
                    if index < usize::from(table.count[len]) {
                        let position = usize::from(table.offset[len]) + index;
                        return table.symbols.get(position).copied();
                    }
                }
            }
            None
        }

        fn decode_all(&mut self, count: usize) -> Option<Vec<String>> {
            let mut entries: Vec<String> = Vec::new();
            let mut previous = String::new();
            let mut current: Option<String> = None;
            let mut remaining = count;
            let mut context = CONTEXTS - 1;
            while remaining > 0 {
                let symbol = self.decode_symbol(context)?;
                remaining -= 1;
                context = usize::from(symbol);
                if symbol < CHARS.len() as u8 {
                    let text = current.as_mut()?;
                    text.push(char::from(CHARS[usize::from(symbol)]));
                } else {
                    if let Some(entry) = current.take() {
                        previous = entry.clone();
                        entries.push(entry);
                    }
                    let prefix = if symbol == (SYMBOLS - 1) as u8 {
                        let mut value = PREFIX_DIRECT;
                        loop {
                            if remaining == 0 {
                                return None;
                            }
                            let extra = self.decode_symbol(context)?;
                            remaining -= 1;
                            context = usize::from(extra);
                            if extra == (SYMBOLS - 1) as u8 {
                                value += SYMBOLS - 1;
                            } else {
                                value += usize::from(extra);
                                break;
                            }
                        }
                        value
                    } else {
                        usize::from(symbol) - CHARS.len()
                    };
                    current = Some(previous.get(..prefix)?.to_string());
                }
            }
            if let Some(entry) = current {
                entries.push(entry);
            }
            Some(entries)
        }
    }

    /// 解码 `encode` 的输出，返回原始后缀列表。
    pub fn decode(table: &EncodedDomainTable) -> Option<Vec<String>> {
        Decoder::new(&table.data, &table.tables).decode_all(table.count)
    }

    #[test]
    fn round_trips_sample_suffixes() {
        let input = [
            "qq.com",
            "baidu.com",
            "weixin.qq.com",
            "www.baidu.com",
            "a.cn",
            "xn--fiqs8s",
            "b.xn--fiqs8s",
        ];
        let table = encode(&input);
        let decoded = decode(&table).expect("decode succeeds");
        let mut expected: Vec<String> = input.iter().map(|s| s.to_string()).collect();
        expected.sort();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn round_trips_long_shared_prefixes() {
        // 公共前缀 ≥ 25 走转义码；≥ 88 需要连续两段转义。
        let base = "a-very-long-shared-prefix-name-for-escape-test";
        let input = [
            format!("{base}.com"),
            format!("{base}-one.cn"),
            format!("{base}-two.cn"),
            format!("{base}-three.net"),
            format!("{base}{base}.org"),
            format!("{base}{base}.net"),
        ];
        let refs: Vec<&str> = input.iter().map(String::as_str).collect();
        let table = encode(&refs);
        let decoded = decode(&table).expect("decode succeeds");
        let mut expected: Vec<String> = input.to_vec();
        expected.sort();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn encodes_china_domain_list_compactly() {
        let suffixes = br_core::geoip::china_domain_suffixes();
        let table = encode(suffixes);
        // 数据 + 码表必须远低于原来的 1.36 MB 字符串。
        assert!(
            table.data.len() + table.tables.len() < 560_000,
            "compressed domain table too large: data={} tables={}",
            table.data.len(),
            table.tables.len()
        );
        let decoded = decode(&table).expect("decode succeeds");
        let mut expected: Vec<String> = suffixes.iter().map(|s| s.to_string()).collect();
        expected.sort();
        expected.dedup();
        assert_eq!(decoded.len(), expected.len());
        assert_eq!(decoded, expected);
        // 抽样确认核心域名在表内。
        assert!(decoded.iter().any(|entry| entry == "baidu.com"));
        assert!(decoded.iter().any(|entry| entry == "tencent-cloud.net"));
        assert!(table.data.is_ascii() && table.tables.is_ascii());
        assert_eq!(table.tables.len(), CONTEXTS * SYMBOLS);
    }

    #[test]
    fn encoding_is_deterministic() {
        let suffixes = ["b.com", "a.com", "a.cn", "c.cn"];
        let first = encode(&suffixes);
        let second = encode(&suffixes);
        assert_eq!(first.data, second.data);
        assert_eq!(first.tables, second.tables);
        assert_eq!(first.count, second.count);
    }
}

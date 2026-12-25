//! 报文读写的基础工具：定长整数、长度前缀切片、u24 追加。

use crate::error::{Error, Result};

/// 顺序读取器：所有越界都返回错误，不 panic。
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn u8(&mut self) -> Result<u8> {
        let bytes = self.take(1)?;
        Ok(bytes[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn u24(&mut self) -> Result<usize> {
        let bytes = self.take(3)?;
        Ok(u24(bytes))
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.remaining() < len {
            return Err(Error::protocol(format!(
                "truncated message: need {len} bytes, {} left",
                self.remaining()
            )));
        }
        let out = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    pub fn bytes_u8(&mut self) -> Result<&'a [u8]> {
        let len = self.u8()? as usize;
        self.take(len)
    }

    pub fn bytes_u16(&mut self) -> Result<&'a [u8]> {
        let len = self.u16()? as usize;
        self.take(len)
    }

    pub fn bytes_u24(&mut self) -> Result<&'a [u8]> {
        let len = self.u24()?;
        self.take(len)
    }

    /// 读出 `len` 字节并返回其上的子读取器。
    pub fn sub(&mut self, len: usize) -> Result<Reader<'a>> {
        Ok(Reader::new(self.take(len)?))
    }

    pub fn sub_u8(&mut self) -> Result<Reader<'a>> {
        let len = self.u8()? as usize;
        self.sub(len)
    }

    pub fn sub_u16(&mut self) -> Result<Reader<'a>> {
        let len = self.u16()? as usize;
        self.sub(len)
    }

    pub fn sub_u24(&mut self) -> Result<Reader<'a>> {
        let len = self.u24()?;
        self.sub(len)
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    pub fn expect_end(&self) -> Result<()> {
        if self.remaining() != 0 {
            return Err(Error::protocol(format!(
                "trailing {} bytes in message",
                self.remaining()
            )));
        }
        Ok(())
    }
}

pub fn u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | bytes[2] as usize
}

pub fn push_u24(out: &mut Vec<u8>, value: usize) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

/// 常量时间比较：长度不同直接返回 false，内容按字节异或累加，不提前退出。
///
/// ring 0.17 把 `constant_time::verify_slices_are_equal` 标成了废弃模块，
/// 这里自己实现一个最小的版本，用于 MAC 与 Finished 校验。
pub fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

/// 追加一个 TLS 扩展：类型 + 长度 + 数据。
pub fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_reads_integers() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05];
        let mut rd = Reader::new(&data);
        assert_eq!(rd.u8().unwrap(), 1);
        assert_eq!(rd.u16().unwrap(), 0x0203);
        assert_eq!(rd.remaining(), 2);
        assert_eq!(rd.take(2).unwrap(), &[0x04, 0x05]);
        assert!(rd.take(1).is_err());
    }

    #[test]
    fn reader_handles_length_prefixes() {
        let data = [0x02, 0xaa, 0xbb, 0x00, 0x01, 0xcc];
        let mut rd = Reader::new(&data);
        assert_eq!(rd.bytes_u8().unwrap(), &[0xaa, 0xbb]);
        assert_eq!(rd.bytes_u16().unwrap(), &[0xcc]);
        rd.expect_end().unwrap();
    }

    #[test]
    fn u24_round_trip() {
        let mut out = Vec::new();
        push_u24(&mut out, 0x123456);
        assert_eq!(out, vec![0x12, 0x34, 0x56]);
        assert_eq!(u24(&out), 0x123456);
    }

    #[test]
    fn reader_rejects_trailing_bytes() {
        let rd = Reader::new(&[1, 2, 3]);
        assert!(rd.expect_end().is_err());
    }

    #[test]
    fn ct_eq_compares_full_length() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }
}

//! 统一错误类型。
//!
//! 约定：错误信息用英文（便于日志检索），上下文通过 `with_context` 逐层补充，
//! 不吞掉底层 IO 错误。

use std::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    /// 底层 IO 错误，保留原始错误
    Io(io::Error),
    /// 配置不合法
    Config(String),
    /// 协议报文不符合预期
    Protocol(String),
    /// TLS 握手或记录层错误
    Tls(String),
    /// REALITY 认证失败
    Reality(String),
    /// 身份认证失败
    Auth(String),
    /// 目标对象不存在
    NotFound(String),
    /// 本地存储（数据库 / 文件）错误
    Storage(String),
    /// 超时
    Timeout,
    /// 明确不支持的特性
    Unsupported(String),
    /// 内部不变量被破坏
    Internal(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn config(msg: impl Into<String>) -> Self {
        Error::Config(msg.into())
    }

    pub fn protocol(msg: impl Into<String>) -> Self {
        Error::Protocol(msg.into())
    }

    pub fn tls(msg: impl Into<String>) -> Self {
        Error::Tls(msg.into())
    }

    pub fn reality(msg: impl Into<String>) -> Self {
        Error::Reality(msg.into())
    }

    pub fn auth(msg: impl Into<String>) -> Self {
        Error::Auth(msg.into())
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Error::NotFound(msg.into())
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        Error::Unsupported(msg.into())
    }

    pub fn timeout() -> Self {
        Error::Timeout
    }

    pub fn storage(msg: impl Into<String>) -> Self {
        Error::Storage(msg.into())
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Error::Internal(msg.into())
    }

    /// 在当前错误上追加一层上下文说明。
    pub fn context(self, what: &str) -> Self {
        match self {
            Error::Io(e) => Error::Io(io::Error::new(e.kind(), format!("{what}: {e}"))),
            Error::Config(m) => Error::Config(format!("{what}: {m}")),
            Error::Protocol(m) => Error::Protocol(format!("{what}: {m}")),
            Error::Tls(m) => Error::Tls(format!("{what}: {m}")),
            Error::Reality(m) => Error::Reality(format!("{what}: {m}")),
            Error::Auth(m) => Error::Auth(format!("{what}: {m}")),
            Error::NotFound(m) => Error::NotFound(format!("{what}: {m}")),
            Error::Storage(m) => Error::Storage(format!("{what}: {m}")),
            Error::Timeout => Error::Protocol(format!("{what}: timeout")),
            Error::Unsupported(m) => Error::Unsupported(format!("{what}: {m}")),
            Error::Internal(m) => Error::Internal(format!("{what}: {m}")),
        }
    }

    /// 是否属于"对端正常关闭"一类，不应记为错误。
    pub fn is_benign(&self) -> bool {
        match self {
            Error::Io(e) => matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
            ),
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Config(m) => write!(f, "config error: {m}"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::Tls(m) => write!(f, "tls error: {m}"),
            Error::Reality(m) => write!(f, "reality error: {m}"),
            Error::Auth(m) => write!(f, "auth error: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Storage(m) => write!(f, "storage error: {m}"),
            Error::Timeout => write!(f, "timeout"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// 给 `Result` 追加上下文的便捷扩展。
pub trait Context<T> {
    fn context(self, what: &str) -> Result<T>;
}

impl<T> Context<T> for Result<T> {
    fn context(self, what: &str) -> Result<T> {
        self.map_err(|e| e.context(what))
    }
}

impl<T> Context<T> for std::result::Result<T, io::Error> {
    fn context(self, what: &str) -> Result<T> {
        self.map_err(|e| Error::Io(io::Error::new(e.kind(), format!("{what}: {e}"))))
    }
}

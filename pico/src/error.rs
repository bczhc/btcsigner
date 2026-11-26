//! Minimal no_std error type (replaces `anyhow`).

use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl Error {
    pub const fn msg(s: &'static str) -> Self {
        Error(s)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for Error {}

impl From<&'static str> for Error {
    fn from(s: &'static str) -> Self {
        Error(s)
    }
}

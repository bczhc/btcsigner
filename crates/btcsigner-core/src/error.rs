//! Minimal `no_std` error type shared across CLI, Pico firmware, and WASM.

use alloc::borrow::Cow;
use alloc::string::String;
use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub Cow<'static, str>);

impl Error {
    pub const fn msg(s: &'static str) -> Self {
        Error(Cow::Borrowed(s))
    }

    pub fn owned(s: String) -> Self {
        Error(Cow::Owned(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for Error {}

impl From<&'static str> for Error {
    fn from(s: &'static str) -> Self {
        Error::msg(s)
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error::owned(s)
    }
}

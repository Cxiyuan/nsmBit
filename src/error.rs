use std::fmt;

/// Errors that map to the exit-code contract in `02-功能规划.md` section 4.5.
#[derive(Debug)]
pub enum ProbeError {
    /// Invalid command line or configuration (exit 2).
    Usage(String),
    /// Missing root/CAP_BPF/CAP_NET_ADMIN (exit 3).
    Permission(String),
    /// Missing interface, kernel or XDP support failure (exit 4).
    Interface(String),
    /// File/disk write failure (exit 5).
    Io(String),
    /// Unexpected internal failure (exit 6).
    Internal(String),
}

impl ProbeError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Permission(_) => 3,
            Self::Interface(_) => 4,
            Self::Io(_) => 5,
            Self::Internal(_) => 6,
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message)
            | Self::Permission(message)
            | Self::Interface(message)
            | Self::Io(message)
            | Self::Internal(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ProbeError {}

impl From<std::io::Error> for ProbeError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

pub fn usage(message: impl Into<String>) -> ProbeError {
    ProbeError::Usage(message.into())
}

pub fn permission(message: impl Into<String>) -> ProbeError {
    ProbeError::Permission(message.into())
}

pub fn interface(message: impl Into<String>) -> ProbeError {
    ProbeError::Interface(message.into())
}

pub fn io(message: impl Into<String>) -> ProbeError {
    ProbeError::Io(message.into())
}

pub fn internal(message: impl Into<String>) -> ProbeError {
    ProbeError::Internal(message.into())
}

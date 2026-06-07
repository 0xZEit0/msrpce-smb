use std::fmt;

use crate::wire::Command;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidPacket(&'static str),
    UnsupportedCommand(u16),
    UnsupportedDialect(u16),
    FrameTooLarge(usize),
    Io(String),
    Status { command: Command, status: NtStatus },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPacket(message) => write!(f, "invalid SMB packet: {message}"),
            Self::UnsupportedCommand(value) => write!(f, "unsupported SMB2 command: 0x{value:04X}"),
            Self::UnsupportedDialect(value) => write!(f, "unsupported SMB dialect: 0x{value:04X}"),
            Self::FrameTooLarge(len) => write!(f, "SMB direct TCP frame too large: {len} bytes"),
            Self::Io(message) => write!(f, "SMB I/O error: {message}"),
            Self::Status { command, status } => {
                if let Some(name) = status.name() {
                    write!(
                        f,
                        "SMB command {command:?} failed with status {name} (0x{:08X})",
                        status.0
                    )
                } else {
                    write!(
                        f,
                        "SMB command {command:?} failed with status 0x{:08X}",
                        status.0
                    )
                }
            }
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtStatus(pub u32);

impl NtStatus {
    pub const SUCCESS: Self = Self(0x0000_0000);
    pub const PENDING: Self = Self(0x0000_0103);
    pub const BUFFER_OVERFLOW: Self = Self(0x8000_0005);
    pub const MORE_PROCESSING_REQUIRED: Self = Self(0xC000_0016);
    pub const INVALID_HANDLE: Self = Self(0xC000_0008);
    pub const INVALID_PARAMETER: Self = Self(0xC000_000D);
    pub const ACCESS_DENIED: Self = Self(0xC000_0022);
    pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xC000_0034);
    pub const LOGON_FAILURE: Self = Self(0xC000_006D);
    pub const NOT_SUPPORTED: Self = Self(0xC000_00BB);
    pub const NETWORK_ACCESS_DENIED: Self = Self(0xC000_00CA);
    pub const PIPE_BROKEN: Self = Self(0xC000_014B);

    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::SUCCESS => Some("STATUS_SUCCESS"),
            Self::PENDING => Some("STATUS_PENDING"),
            Self::BUFFER_OVERFLOW => Some("STATUS_BUFFER_OVERFLOW"),
            Self::MORE_PROCESSING_REQUIRED => Some("STATUS_MORE_PROCESSING_REQUIRED"),
            Self::INVALID_HANDLE => Some("STATUS_INVALID_HANDLE"),
            Self::INVALID_PARAMETER => Some("STATUS_INVALID_PARAMETER"),
            Self::ACCESS_DENIED => Some("STATUS_ACCESS_DENIED"),
            Self::OBJECT_NAME_NOT_FOUND => Some("STATUS_OBJECT_NAME_NOT_FOUND"),
            Self::LOGON_FAILURE => Some("STATUS_LOGON_FAILURE"),
            Self::NOT_SUPPORTED => Some("STATUS_NOT_SUPPORTED"),
            Self::NETWORK_ACCESS_DENIED => Some("STATUS_NETWORK_ACCESS_DENIED"),
            Self::PIPE_BROKEN => Some("STATUS_PIPE_BROKEN"),
            _ => None,
        }
    }
}

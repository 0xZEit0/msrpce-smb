use crate::wire::utf16le_bytes;
use crate::{Error, Result};

pub struct TreeConnectRequest {
    pub path: String,
}

impl TreeConnectRequest {
    pub fn ipc(server: &str) -> Self {
        Self {
            path: format!(r"\\{server}\IPC$"),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let path = utf16le_bytes(&self.path);
        let mut bytes = Vec::with_capacity(8 + path.len());
        bytes.extend_from_slice(&9u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&72u16.to_le_bytes());
        bytes.extend_from_slice(&(path.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&path);
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeConnectResponse {
    pub share_type: u8,
    pub share_flags: u32,
    pub capabilities: u32,
    pub maximal_access: u32,
}

impl TreeConnectResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&16u16.to_le_bytes());
        bytes.push(self.share_type);
        bytes.push(0);
        bytes.extend_from_slice(&self.share_flags.to_le_bytes());
        bytes.extend_from_slice(&self.capabilities.to_le_bytes());
        bytes.extend_from_slice(&self.maximal_access.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 16 {
            return Err(Error::InvalidPacket(
                "SMB2 tree connect response requires 16 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 16 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 tree connect response structure size",
            ));
        }
        Ok(Self {
            share_type: bytes[2],
            share_flags: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            capabilities: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            maximal_access: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeDisconnectRequest;

impl TreeDisconnectRequest {
    pub fn encode(&self) -> Vec<u8> {
        vec![4, 0, 0, 0]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeDisconnectResponse;

impl TreeDisconnectResponse {
    pub fn encode(&self) -> Vec<u8> {
        vec![4, 0, 0, 0]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_empty_four_byte_body(bytes, "tree disconnect response")?;
        Ok(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoffRequest;

impl LogoffRequest {
    pub fn encode(&self) -> Vec<u8> {
        vec![4, 0, 0, 0]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoffResponse;

impl LogoffResponse {
    pub fn encode(&self) -> Vec<u8> {
        vec![4, 0, 0, 0]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_empty_four_byte_body(bytes, "logoff response")?;
        Ok(Self)
    }
}

fn decode_empty_four_byte_body(bytes: &[u8], name: &'static str) -> Result<()> {
    if bytes.len() < 4 {
        return Err(Error::InvalidPacket("SMB2 empty response requires 4 bytes"));
    }
    if u16::from_le_bytes([bytes[0], bytes[1]]) != 4 {
        return Err(Error::InvalidPacket(match name {
            "tree disconnect response" => "invalid SMB2 tree disconnect response structure size",
            "logoff response" => "invalid SMB2 logoff response structure size",
            _ => "invalid SMB2 empty response structure size",
        }));
    }
    Ok(())
}

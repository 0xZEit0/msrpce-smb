use crate::{Error, NtStatus, Result};

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Command {
    Negotiate = 0x0000,
    SessionSetup = 0x0001,
    Logoff = 0x0002,
    TreeConnect = 0x0003,
    TreeDisconnect = 0x0004,
    Create = 0x0005,
    Close = 0x0006,
    Read = 0x0008,
    Write = 0x0009,
    Ioctl = 0x000B,
}

impl TryFrom<u16> for Command {
    type Error = Error;

    fn try_from(value: u16) -> Result<Self> {
        match value {
            0x0000 => Ok(Self::Negotiate),
            0x0001 => Ok(Self::SessionSetup),
            0x0002 => Ok(Self::Logoff),
            0x0003 => Ok(Self::TreeConnect),
            0x0004 => Ok(Self::TreeDisconnect),
            0x0005 => Ok(Self::Create),
            0x0006 => Ok(Self::Close),
            0x0008 => Ok(Self::Read),
            0x0009 => Ok(Self::Write),
            0x000B => Ok(Self::Ioctl),
            _ => Err(Error::UnsupportedCommand(value)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dialect {
    Smb202 = 0x0202,
    Smb210 = 0x0210,
    Smb300 = 0x0300,
    Smb302 = 0x0302,
    Smb311 = 0x0311,
}

impl TryFrom<u16> for Dialect {
    type Error = Error;

    fn try_from(value: u16) -> Result<Self> {
        match value {
            0x0202 => Ok(Self::Smb202),
            0x0210 => Ok(Self::Smb210),
            0x0300 => Ok(Self::Smb300),
            0x0302 => Ok(Self::Smb302),
            0x0311 => Ok(Self::Smb311),
            _ => Err(Error::UnsupportedDialect(value)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Smb2Header {
    pub credit_charge: u16,
    pub status: NtStatus,
    pub command: Command,
    pub credits: u16,
    pub flags: u32,
    pub next_command: u32,
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub signature: [u8; 16],
}

impl Smb2Header {
    pub const LEN: usize = 64;

    pub fn request(command: Command, message_id: u64) -> Self {
        Self {
            credit_charge: 1,
            status: NtStatus::SUCCESS,
            command,
            credits: 1,
            flags: 0,
            next_command: 0,
            message_id,
            tree_id: 0,
            session_id: 0,
            signature: [0; 16],
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; Self::LEN];
        bytes[0..4].copy_from_slice(b"\xFESMB");
        bytes[4..6].copy_from_slice(&64u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&self.credit_charge.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.status.0.to_le_bytes());
        bytes[12..14].copy_from_slice(&(self.command as u16).to_le_bytes());
        bytes[14..16].copy_from_slice(&self.credits.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.flags.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.next_command.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.message_id.to_le_bytes());
        bytes[32..36].copy_from_slice(&0u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.tree_id.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.session_id.to_le_bytes());
        bytes[48..64].copy_from_slice(&self.signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::LEN {
            return Err(Error::InvalidPacket("SMB2 header requires 64 bytes"));
        }
        if &bytes[0..4] != b"\xFESMB" {
            return Err(Error::InvalidPacket("invalid SMB2 protocol id"));
        }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != 64 {
            return Err(Error::InvalidPacket("invalid SMB2 header structure size"));
        }

        let mut signature = [0u8; 16];
        signature.copy_from_slice(&bytes[48..64]);

        Ok(Self {
            credit_charge: u16::from_le_bytes([bytes[6], bytes[7]]),
            status: NtStatus(u32::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11],
            ])),
            command: Command::try_from(u16::from_le_bytes([bytes[12], bytes[13]]))?,
            credits: u16::from_le_bytes([bytes[14], bytes[15]]),
            flags: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            next_command: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            message_id: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            tree_id: u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
            session_id: u64::from_le_bytes([
                bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                bytes[47],
            ]),
            signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Smb2Packet {
    pub header: Smb2Header,
    pub body: Vec<u8>,
}

impl Smb2Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Smb2Header::LEN + self.body.len());
        bytes.extend_from_slice(&self.header.encode());
        bytes.extend_from_slice(&self.body);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Smb2Header::LEN {
            return Err(Error::InvalidPacket("SMB2 packet requires a header"));
        }
        Ok(Self {
            header: Smb2Header::decode(&bytes[..Smb2Header::LEN])?,
            body: bytes[Smb2Header::LEN..].to_vec(),
        })
    }
}

pub struct NetBiosFrame;

impl NetBiosFrame {
    pub const MAX_PAYLOAD_LEN: usize = 0x00FF_FFFF;

    pub fn encode(payload: &[u8]) -> Vec<u8> {
        assert!(
            payload.len() <= Self::MAX_PAYLOAD_LEN,
            "SMB direct TCP payload exceeds 24-bit length"
        );
        let len = payload.len() as u32;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.push(0);
        frame.push(((len >> 16) & 0xFF) as u8);
        frame.push(((len >> 8) & 0xFF) as u8);
        frame.push((len & 0xFF) as u8);
        frame.extend_from_slice(payload);
        frame
    }

    pub fn payload_length(prefix: &[u8]) -> Result<usize> {
        if prefix.len() < 4 {
            return Err(Error::InvalidPacket(
                "SMB direct TCP prefix requires 4 bytes",
            ));
        }
        if prefix[0] != 0 {
            return Err(Error::InvalidPacket(
                "SMB direct TCP reserved byte must be zero",
            ));
        }
        Ok(((prefix[1] as usize) << 16) | ((prefix[2] as usize) << 8) | prefix[3] as usize)
    }
}

pub(crate) fn utf16le_bytes(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

use crate::{Command, Dialect, Error, Result, Smb2Header, Smb2Packet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiateContextType {
    PreauthIntegrityCapabilities,
    EncryptionCapabilities,
    SigningCapabilities,
    Unknown(u16),
}

impl NegotiateContextType {
    fn value(&self) -> u16 {
        match self {
            Self::PreauthIntegrityCapabilities => 0x0001,
            Self::EncryptionCapabilities => 0x0002,
            Self::SigningCapabilities => 0x0008,
            Self::Unknown(value) => *value,
        }
    }
}

impl From<u16> for NegotiateContextType {
    fn from(value: u16) -> Self {
        match value {
            0x0001 => Self::PreauthIntegrityCapabilities,
            0x0002 => Self::EncryptionCapabilities,
            0x0008 => Self::SigningCapabilities,
            _ => Self::Unknown(value),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiateContext {
    pub context_type: NegotiateContextType,
    pub data: Vec<u8>,
}

impl NegotiateContext {
    const PREAUTH_SHA512: u16 = 0x0001;
    const SIGNING_AES_CMAC: u16 = 0x0001;
    const ENCRYPTION_AES128_CCM: u16 = 0x0001;

    pub fn preauth_sha512(salt: Vec<u8>) -> Self {
        let mut data = Vec::with_capacity(6 + salt.len());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&(salt.len() as u16).to_le_bytes());
        data.extend_from_slice(&Self::PREAUTH_SHA512.to_le_bytes());
        data.extend_from_slice(&salt);
        Self {
            context_type: NegotiateContextType::PreauthIntegrityCapabilities,
            data,
        }
    }

    pub fn signing_aes_cmac() -> Self {
        Self {
            context_type: NegotiateContextType::SigningCapabilities,
            data: vec![1, 0, Self::SIGNING_AES_CMAC as u8, 0],
        }
    }

    pub fn encryption_aes128_ccm() -> Self {
        Self {
            context_type: NegotiateContextType::EncryptionCapabilities,
            data: vec![1, 0, Self::ENCRYPTION_AES128_CCM as u8, 0],
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + self.data.len() + 7);
        bytes.extend_from_slice(&self.context_type.value().to_le_bytes());
        bytes.extend_from_slice(&(self.data.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&self.data);
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        bytes
    }

    pub fn decode_list(bytes: &[u8], mut offset: usize, count: u16) -> Result<Vec<Self>> {
        let mut contexts = Vec::with_capacity(count as usize);
        for _ in 0..count {
            if offset.checked_add(8).is_none_or(|end| end > bytes.len()) {
                return Err(Error::InvalidPacket(
                    "SMB2 negotiate context header is truncated",
                ));
            }
            let context_type = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]).into();
            let data_len = u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
            let data_start = offset + 8;
            let data_end = data_start
                .checked_add(data_len)
                .ok_or(Error::InvalidPacket("SMB2 negotiate context overflow"))?;
            if data_end > bytes.len() {
                return Err(Error::InvalidPacket(
                    "SMB2 negotiate context data is truncated",
                ));
            }
            contexts.push(Self {
                context_type,
                data: bytes[data_start..data_end].to_vec(),
            });
            offset = data_end.next_multiple_of(8);
        }
        Ok(contexts)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiateRequest {
    pub dialects: Vec<Dialect>,
    pub security_mode: u16,
    pub capabilities: u32,
    pub client_guid: [u8; 16],
}

impl NegotiateRequest {
    pub const SIGNING_ENABLED: u16 = 0x0001;

    pub fn new(dialects: Vec<Dialect>) -> Self {
        Self {
            dialects,
            security_mode: Self::SIGNING_ENABLED,
            capabilities: 0,
            client_guid: [0; 16],
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let contexts = self.negotiate_contexts();
        let mut bytes = Vec::with_capacity(36 + self.dialects.len() * 2 + contexts.len() * 32);
        bytes.extend_from_slice(&36u16.to_le_bytes());
        bytes.extend_from_slice(&(self.dialects.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&self.security_mode.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&self.capabilities.to_le_bytes());
        bytes.extend_from_slice(&self.client_guid);
        let context_offset = if contexts.is_empty() {
            0
        } else {
            (Smb2Header::LEN + 36 + self.dialects.len() * 2).next_multiple_of(8) as u32
        };
        bytes.extend_from_slice(&context_offset.to_le_bytes());
        bytes.extend_from_slice(&(contexts.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        for dialect in &self.dialects {
            bytes.extend_from_slice(&(*dialect as u16).to_le_bytes());
        }
        if !contexts.is_empty() {
            while !(Smb2Header::LEN + bytes.len()).is_multiple_of(8) {
                bytes.push(0);
            }
            for context in contexts {
                bytes.extend_from_slice(&context.encode());
            }
        }
        bytes
    }

    fn negotiate_contexts(&self) -> Vec<NegotiateContext> {
        if self.dialects.contains(&Dialect::Smb311) {
            vec![
                NegotiateContext::preauth_sha512(Vec::new()),
                NegotiateContext::signing_aes_cmac(),
            ]
        } else {
            Vec::new()
        }
    }

    pub fn packet(&self, message_id: u64) -> Smb2Packet {
        Smb2Packet {
            header: Smb2Header::request(Command::Negotiate, message_id),
            body: self.encode(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiateResponse {
    pub security_mode: u16,
    pub dialect: Dialect,
    pub server_guid: [u8; 16],
    pub capabilities: u32,
    pub max_transact_size: u32,
    pub max_read_size: u32,
    pub max_write_size: u32,
    pub system_time: u64,
    pub server_start_time: u64,
    pub security_buffer: Vec<u8>,
    pub contexts: Vec<NegotiateContext>,
}

impl NegotiateResponse {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 64 {
            return Err(Error::InvalidPacket(
                "SMB2 negotiate response requires at least 64 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 65 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 negotiate response structure size",
            ));
        }

        let security_buffer_offset = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
        let security_buffer_length = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
        let security_buffer_start =
            security_buffer_offset
                .checked_sub(Smb2Header::LEN)
                .ok_or(Error::InvalidPacket(
                    "SMB2 negotiate security buffer offset before body",
                ))?;
        let security_buffer_end = security_buffer_start
            .checked_add(security_buffer_length)
            .ok_or(Error::InvalidPacket(
                "SMB2 negotiate security buffer overflow",
            ))?;
        if security_buffer_end > bytes.len() {
            return Err(Error::InvalidPacket(
                "SMB2 negotiate security buffer is truncated",
            ));
        }

        let mut server_guid = [0u8; 16];
        server_guid.copy_from_slice(&bytes[8..24]);

        let dialect = Dialect::try_from(u16::from_le_bytes([bytes[4], bytes[5]]))?;
        let context_count = if dialect == Dialect::Smb311 {
            u16::from_le_bytes([bytes[6], bytes[7]])
        } else {
            0
        };
        let context_offset =
            u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        let context_start = if context_offset == 0 {
            0
        } else {
            context_offset
                .checked_sub(Smb2Header::LEN)
                .ok_or(Error::InvalidPacket(
                    "SMB2 negotiate context offset before body",
                ))?
        };
        let contexts = if context_count == 0 {
            Vec::new()
        } else {
            NegotiateContext::decode_list(bytes, context_start, context_count)?
        };

        Ok(Self {
            security_mode: u16::from_le_bytes([bytes[2], bytes[3]]),
            dialect,
            server_guid,
            capabilities: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            max_transact_size: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            max_read_size: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
            max_write_size: u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
            system_time: u64::from_le_bytes([
                bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                bytes[47],
            ]),
            server_start_time: u64::from_le_bytes([
                bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54],
                bytes[55],
            ]),
            security_buffer: bytes[security_buffer_start..security_buffer_end].to_vec(),
            contexts,
        })
    }

    pub fn supports_preauth_sha512(&self) -> bool {
        self.contexts.iter().any(|context| {
            context.context_type == NegotiateContextType::PreauthIntegrityCapabilities
                && context.data.len() >= 6
                && context.data[4..6] == NegotiateContext::PREAUTH_SHA512.to_le_bytes()
        })
    }

    pub fn supports_aes_cmac_signing(&self) -> bool {
        self.contexts.iter().any(|context| {
            context.context_type == NegotiateContextType::SigningCapabilities
                && context.data.len() >= 4
                && context.data[2..4] == NegotiateContext::SIGNING_AES_CMAC.to_le_bytes()
        })
    }

    pub fn supports_encryption(&self) -> bool {
        self.contexts
            .iter()
            .any(|context| context.context_type == NegotiateContextType::EncryptionCapabilities)
    }
}

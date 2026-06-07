use crate::wire::utf16le_bytes;
use crate::{Error, Result, Smb2Header};

pub struct FileAccessMask;
impl FileAccessMask {
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
}

pub struct FileAttributes;
impl FileAttributes {
    pub const NORMAL: u32 = 0x0000_0080;
}

pub struct ShareAccess;
impl ShareAccess {
    pub const READ: u32 = 0x0000_0001;
    pub const WRITE: u32 = 0x0000_0002;
}

pub struct CreateDisposition;
impl CreateDisposition {
    pub const OPEN: u32 = 0x0000_0001;
}

pub struct CreateOptions;
impl CreateOptions {
    pub const NON_DIRECTORY_FILE: u32 = 0x0000_0040;
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpersonationLevel {
    Anonymous = 0,
    Identification = 1,
    Impersonation = 2,
    Delegate = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    pub name: String,
    pub desired_access: u32,
    pub file_attributes: u32,
    pub share_access: u32,
    pub create_disposition: u32,
    pub create_options: u32,
}

impl CreateRequest {
    pub fn named_pipe(pipe: &str) -> Self {
        Self {
            name: normalize_pipe_name(pipe),
            desired_access: FileAccessMask::GENERIC_READ | FileAccessMask::GENERIC_WRITE,
            file_attributes: FileAttributes::NORMAL,
            share_access: ShareAccess::READ | ShareAccess::WRITE,
            create_disposition: CreateDisposition::OPEN,
            create_options: CreateOptions::NON_DIRECTORY_FILE,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let name = utf16le_bytes(&self.name);
        let mut bytes = Vec::with_capacity(56 + name.len());
        bytes.extend_from_slice(&57u16.to_le_bytes());
        bytes.push(0);
        bytes.push(ImpersonationLevel::Impersonation as u8);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&self.desired_access.to_le_bytes());
        bytes.extend_from_slice(&self.file_attributes.to_le_bytes());
        bytes.extend_from_slice(&self.share_access.to_le_bytes());
        bytes.extend_from_slice(&self.create_disposition.to_le_bytes());
        bytes.extend_from_slice(&self.create_options.to_le_bytes());
        bytes.extend_from_slice(&120u16.to_le_bytes());
        bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&name);
        bytes
    }
}

fn normalize_pipe_name(pipe: &str) -> String {
    let pipe = pipe.trim_start_matches('\\');
    pipe.strip_prefix(r"pipe\").unwrap_or(pipe).to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub persistent: u64,
    pub volatile: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateResponse {
    pub file_id: FileId,
}

impl CreateResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; 88];
        bytes[0..2].copy_from_slice(&89u16.to_le_bytes());
        bytes[64..72].copy_from_slice(&self.file_id.persistent.to_le_bytes());
        bytes[72..80].copy_from_slice(&self.file_id.volatile.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 80 {
            return Err(Error::InvalidPacket(
                "SMB2 create response requires at least 80 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 89 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 create response structure size",
            ));
        }
        Ok(Self {
            file_id: FileId {
                persistent: u64::from_le_bytes([
                    bytes[64], bytes[65], bytes[66], bytes[67], bytes[68], bytes[69], bytes[70],
                    bytes[71],
                ]),
                volatile: u64::from_le_bytes([
                    bytes[72], bytes[73], bytes[74], bytes[75], bytes[76], bytes[77], bytes[78],
                    bytes[79],
                ]),
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRequest {
    pub file_id: FileId,
    pub length: u32,
    pub offset: u64,
}

impl ReadRequest {
    pub fn new(file_id: FileId, length: u32) -> Self {
        Self {
            file_id,
            length,
            offset: 0,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(49);
        bytes.extend_from_slice(&49u16.to_le_bytes());
        bytes.push(0);
        bytes.push(0);
        bytes.extend_from_slice(&self.length.to_le_bytes());
        bytes.extend_from_slice(&self.offset.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.persistent.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.volatile.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.push(0);
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResponse {
    pub data: Vec<u8>,
}

impl ReadResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16 + self.data.len());
        bytes.extend_from_slice(&17u16.to_le_bytes());
        bytes.push(80);
        bytes.push(0);
        bytes.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&self.data);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 16 {
            return Err(Error::InvalidPacket(
                "SMB2 read response requires at least 16 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 17 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 read response structure size",
            ));
        }
        let data_offset = bytes[2] as usize;
        let data_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let local_start = data_offset
            .checked_sub(Smb2Header::LEN)
            .ok_or(Error::InvalidPacket(
                "read response data offset before body",
            ))?;
        let local_end = local_start
            .checked_add(data_len)
            .ok_or(Error::InvalidPacket("read response data overflow"))?;
        if local_end > bytes.len() {
            return Err(Error::InvalidPacket("read response data is truncated"));
        }
        Ok(Self {
            data: bytes[local_start..local_end].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRequest {
    pub file_id: FileId,
    pub offset: u64,
    pub data: Vec<u8>,
}

impl WriteRequest {
    pub fn new(file_id: FileId, data: Vec<u8>) -> Self {
        Self {
            file_id,
            offset: 0,
            data,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(48 + self.data.len());
        bytes.extend_from_slice(&49u16.to_le_bytes());
        bytes.extend_from_slice(&112u16.to_le_bytes());
        bytes.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.offset.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.persistent.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.volatile.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&self.data);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 48 {
            return Err(Error::InvalidPacket(
                "SMB2 write request requires at least 48 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 49 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 write request structure size",
            ));
        }
        let data_offset = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        let data_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let local_start = data_offset
            .checked_sub(Smb2Header::LEN)
            .ok_or(Error::InvalidPacket(
                "write request data offset before body",
            ))?;
        let local_end = local_start
            .checked_add(data_len)
            .ok_or(Error::InvalidPacket("write request data overflow"))?;
        if local_end > bytes.len() {
            return Err(Error::InvalidPacket("write request data is truncated"));
        }
        Ok(Self {
            offset: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            file_id: FileId {
                persistent: u64::from_le_bytes([
                    bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                    bytes[23],
                ]),
                volatile: u64::from_le_bytes([
                    bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                    bytes[31],
                ]),
            },
            data: bytes[local_start..local_end].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteResponse {
    pub count: u32,
}

impl WriteResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&17u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&self.count.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(Error::InvalidPacket(
                "SMB2 write response requires at least 8 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 17 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 write response structure size",
            ));
        }
        Ok(Self {
            count: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoctlRequest {
    pub ctl_code: u32,
    pub file_id: FileId,
    pub input: Vec<u8>,
    pub max_output_response: u32,
    pub flags: u32,
}

impl IoctlRequest {
    pub const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;

    pub fn pipe_transceive(file_id: FileId, input: Vec<u8>, max_output_response: u32) -> Self {
        Self {
            ctl_code: Self::FSCTL_PIPE_TRANSCEIVE,
            file_id,
            input,
            max_output_response,
            flags: 1,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(56 + self.input.len());
        bytes.extend_from_slice(&57u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&self.ctl_code.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.persistent.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.volatile.to_le_bytes());
        bytes.extend_from_slice(&120u32.to_le_bytes());
        bytes.extend_from_slice(&(self.input.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&120u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&self.max_output_response.to_le_bytes());
        bytes.extend_from_slice(&self.flags.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&self.input);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 56 {
            return Err(Error::InvalidPacket(
                "SMB2 ioctl request requires at least 56 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 57 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 ioctl request structure size",
            ));
        }
        let input_offset =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]) as usize;
        let input_len = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]) as usize;
        let local_start = input_offset
            .checked_sub(Smb2Header::LEN)
            .ok_or(Error::InvalidPacket(
                "ioctl request input offset before body",
            ))?;
        let local_end = local_start
            .checked_add(input_len)
            .ok_or(Error::InvalidPacket("ioctl request input overflow"))?;
        if local_end > bytes.len() {
            return Err(Error::InvalidPacket("ioctl request input is truncated"));
        }
        Ok(Self {
            ctl_code: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            file_id: FileId {
                persistent: u64::from_le_bytes([
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                    bytes[15],
                ]),
                volatile: u64::from_le_bytes([
                    bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                    bytes[23],
                ]),
            },
            input: bytes[local_start..local_end].to_vec(),
            max_output_response: u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
            flags: u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoctlResponse {
    pub output: Vec<u8>,
}

impl IoctlResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(48 + self.output.len());
        bytes.extend_from_slice(&49u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&IoctlRequest::FSCTL_PIPE_TRANSCEIVE.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.extend_from_slice(&112u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&112u32.to_le_bytes());
        bytes.extend_from_slice(&(self.output.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&self.output);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 48 {
            return Err(Error::InvalidPacket(
                "SMB2 ioctl response requires at least 48 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 49 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 ioctl response structure size",
            ));
        }
        let output_offset =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]) as usize;
        let output_len = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]) as usize;
        let local_start =
            output_offset
                .checked_sub(Smb2Header::LEN)
                .ok_or(Error::InvalidPacket(
                    "ioctl response output offset before body",
                ))?;
        let local_end = local_start
            .checked_add(output_len)
            .ok_or(Error::InvalidPacket("ioctl response output overflow"))?;
        if local_end > bytes.len() {
            return Err(Error::InvalidPacket("ioctl response output is truncated"));
        }
        Ok(Self {
            output: bytes[local_start..local_end].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseRequest {
    pub file_id: FileId,
    pub flags: u16,
}

impl CloseRequest {
    pub fn new(file_id: FileId) -> Self {
        Self { file_id, flags: 0 }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(24);
        bytes.extend_from_slice(&24u16.to_le_bytes());
        bytes.extend_from_slice(&self.flags.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.persistent.to_le_bytes());
        bytes.extend_from_slice(&self.file_id.volatile.to_le_bytes());
        bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseResponse;

impl CloseResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; 60];
        bytes[0..2].copy_from_slice(&60u16.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 60 {
            return Err(Error::InvalidPacket(
                "SMB2 close response requires 60 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 60 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 close response structure size",
            ));
        }
        Ok(Self)
    }
}

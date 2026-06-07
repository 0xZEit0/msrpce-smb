use std::io::{Read, Write};

use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};

use crate::{
    CloseRequest, CloseResponse, Command, CreateRequest, CreateResponse, Dialect, Error, FileId,
    IoctlRequest, IoctlResponse, LogoffRequest, LogoffResponse, NegotiateRequest,
    NegotiateResponse, NetBiosFrame, NtStatus, ReadRequest, ReadResponse, Result,
    SessionSetupRequest, SessionSetupResponse, Smb2Header, Smb2Packet, SmbAuthProvider,
    SmbNamedPipe, TreeConnectRequest, TreeConnectResponse, TreeDisconnectRequest,
    TreeDisconnectResponse, WriteRequest, WriteResponse,
};

pub struct Smb2Transport<T> {
    stream: T,
    next_message_id: u64,
    available_credits: u16,
    session_id: u64,
    signing_key: Option<Vec<u8>>,
    dialect: Option<Dialect>,
    max_transact_size: Option<u32>,
    max_read_size: Option<u32>,
    max_write_size: Option<u32>,
    preauth_integrity_hash: Option<[u8; 64]>,
}

const SMB2_FLAGS_SIGNED: u32 = 0x0000_0008;

impl<T: Read + Write> Smb2Transport<T> {
    pub fn new(stream: T) -> Self {
        Self {
            stream,
            next_message_id: 0,
            available_credits: 1,
            session_id: 0,
            signing_key: None,
            dialect: None,
            max_transact_size: None,
            max_read_size: None,
            max_write_size: None,
            preauth_integrity_hash: None,
        }
    }

    pub fn with_session_id(mut self, session_id: u64) -> Self {
        self.session_id = session_id;
        self
    }

    pub fn stream(&self) -> &T {
        &self.stream
    }

    pub fn stream_mut(&mut self) -> &mut T {
        &mut self.stream
    }

    pub fn into_stream(self) -> T {
        self.stream
    }

    pub fn next_message_id(&self) -> u64 {
        self.next_message_id
    }

    pub fn available_credits(&self) -> u16 {
        self.available_credits
    }

    pub fn max_transact_size(&self) -> Option<u32> {
        self.max_transact_size
    }

    pub fn max_read_size(&self) -> Option<u32> {
        self.max_read_size
    }

    pub fn max_write_size(&self) -> Option<u32> {
        self.max_write_size
    }

    pub fn preauth_integrity_hash(&self) -> Option<[u8; 64]> {
        self.preauth_integrity_hash
    }

    pub fn set_signing_key(&mut self, signing_key: Vec<u8>) {
        self.signing_key = Some(signing_key);
    }

    pub fn send_packet(&mut self, packet: &Smb2Packet) -> Result<()> {
        self.send_packet_bytes(packet).map(|_| ())
    }

    fn send_packet_bytes(&mut self, packet: &Smb2Packet) -> Result<Vec<u8>> {
        let packet = self.signed_packet(packet)?;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            command = ?packet.header.command,
            message_id = packet.header.message_id,
            session_id = packet.header.session_id,
            tree_id = packet.header.tree_id,
            body_len = packet.body.len(),
            signed = packet.header.flags & SMB2_FLAGS_SIGNED != 0,
            "sending SMB2 packet"
        );
        let packet_bytes = packet.encode();
        let frame = NetBiosFrame::encode(&packet_bytes);
        self.stream
            .write_all(&frame)
            .map_err(|err| Error::Io(format!("write failed: {err}")))?;
        self.stream
            .flush()
            .map_err(|err| Error::Io(format!("flush failed: {err}")))?;
        Ok(packet_bytes)
    }

    fn signed_packet(&self, packet: &Smb2Packet) -> Result<Smb2Packet> {
        let Some(signing_key) = &self.signing_key else {
            return Ok(packet.clone());
        };
        let mut signed = packet.clone();
        signed.header.flags |= SMB2_FLAGS_SIGNED;
        signed.header.signature = [0; 16];

        let signature = self.compute_signature(signing_key, &signed.encode())?;
        signed.header.signature.copy_from_slice(&signature);
        Ok(signed)
    }

    fn compute_signature(&self, session_key: &[u8], bytes: &[u8]) -> Result<[u8; 16]> {
        match self.dialect {
            Some(Dialect::Smb300 | Dialect::Smb302) => {
                let signing_key = smb3_signing_key(session_key)?;
                let mut mac = Cmac::<Aes128>::new_from_slice(&signing_key)
                    .map_err(|err| Error::Io(format!("SMB3 signing key failed: {err}")))?;
                mac.update(bytes);
                let signature = mac.finalize().into_bytes();
                let mut out = [0u8; 16];
                out.copy_from_slice(&signature);
                Ok(out)
            }
            Some(Dialect::Smb311) => {
                let preauth_hash = self.preauth_integrity_hash.ok_or(Error::InvalidPacket(
                    "SMB 3.1.1 preauth hash is not available for signing",
                ))?;
                let signing_key = smb311_signing_key(session_key, &preauth_hash)?;
                let mut mac = Cmac::<Aes128>::new_from_slice(&signing_key)
                    .map_err(|err| Error::Io(format!("SMB 3.1.1 signing key failed: {err}")))?;
                mac.update(bytes);
                let signature = mac.finalize().into_bytes();
                let mut out = [0u8; 16];
                out.copy_from_slice(&signature);
                Ok(out)
            }
            _ => {
                let mut mac = Hmac::<Sha256>::new_from_slice(session_key)
                    .map_err(|err| Error::Io(format!("SMB2 signing key failed: {err}")))?;
                mac.update(bytes);
                let signature = mac.finalize().into_bytes();
                let mut out = [0u8; 16];
                out.copy_from_slice(&signature[..16]);
                Ok(out)
            }
        }
    }

    pub fn recv_packet(&mut self) -> Result<Smb2Packet> {
        let (packet, _) = self.recv_packet_bytes()?;
        Ok(packet)
    }

    fn recv_packet_bytes(&mut self) -> Result<(Smb2Packet, Vec<u8>)> {
        let mut prefix = [0u8; 4];
        self.stream
            .read_exact(&mut prefix)
            .map_err(|err| Error::Io(format!("read frame prefix failed: {err}")))?;
        let payload_len = NetBiosFrame::payload_length(&prefix)?;
        let mut payload = vec![0u8; payload_len];
        self.stream
            .read_exact(&mut payload)
            .map_err(|err| Error::Io(format!("read frame payload failed: {err}")))?;
        let packet = Smb2Packet::decode(&payload)?;
        self.verify_response_signature(&packet)?;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            command = ?packet.header.command,
            status = packet.header.status.name().unwrap_or("UNKNOWN_STATUS"),
            status_code = format_args!("0x{:08X}", packet.header.status.0),
            message_id = packet.header.message_id,
            session_id = packet.header.session_id,
            tree_id = packet.header.tree_id,
            body_len = packet.body.len(),
            signed = packet.header.flags & SMB2_FLAGS_SIGNED != 0,
            "received SMB2 packet"
        );
        Ok((packet, payload))
    }

    fn update_preauth_integrity_hash(&mut self, packet_bytes: &[u8]) {
        if let Some(previous) = self.preauth_integrity_hash {
            self.preauth_integrity_hash = Some(update_preauth_hash(previous, packet_bytes));
        }
    }

    fn verify_response_signature(&self, packet: &Smb2Packet) -> Result<()> {
        let Some(signing_key) = &self.signing_key else {
            return Ok(());
        };
        if packet.header.flags & SMB2_FLAGS_SIGNED == 0 {
            return Err(Error::InvalidPacket("SMB2 response is not signed"));
        }

        let received_signature = packet.header.signature;
        let mut unsigned = packet.clone();
        unsigned.header.signature = [0; 16];
        let expected_signature = self.compute_signature(signing_key, &unsigned.encode())?;
        if received_signature != expected_signature {
            return Err(Error::InvalidPacket("SMB2 response signature mismatch"));
        }
        Ok(())
    }

    pub fn transact(
        &mut self,
        expected_command: Command,
        request: Smb2Packet,
    ) -> Result<Smb2Packet> {
        self.transact_accepting(expected_command, request, &[NtStatus::SUCCESS])
    }

    fn transact_accepting(
        &mut self,
        expected_command: Command,
        mut request: Smb2Packet,
        allowed_statuses: &[NtStatus],
    ) -> Result<Smb2Packet> {
        let message_id = self.next_message_id;
        self.next_message_id = self.next_message_id.wrapping_add(1);
        request.header.message_id = message_id;
        request.header.command = expected_command;
        request.header.credits = self.available_credits.max(1);
        let expected_session_id = request.header.session_id;
        let expected_tree_id = request.header.tree_id;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            command = ?expected_command,
            message_id,
            allowed_statuses = allowed_statuses.len(),
            "starting SMB2 transaction"
        );
        let request_bytes = self.send_packet_bytes(&request)?;
        if expected_command == Command::Negotiate {
            self.update_preauth_integrity_hash(&request_bytes);
        }

        let (response, response_bytes) = self.recv_packet_bytes()?;
        if expected_command == Command::Negotiate {
            self.update_preauth_integrity_hash(&response_bytes);
        }
        if response.header.message_id != message_id {
            return Err(Error::InvalidPacket("SMB2 response message id mismatch"));
        }
        if response.header.command != expected_command {
            return Err(Error::InvalidPacket("SMB2 response command mismatch"));
        }
        if expected_session_id != 0 && response.header.session_id != expected_session_id {
            return Err(Error::InvalidPacket("SMB2 response session id mismatch"));
        }
        if expected_tree_id != 0 && response.header.tree_id != expected_tree_id {
            return Err(Error::InvalidPacket("SMB2 response tree id mismatch"));
        }
        self.available_credits = response.header.credits.max(1);
        if !allowed_statuses.contains(&response.header.status) {
            return Err(Error::Status {
                command: expected_command,
                status: response.header.status,
            });
        }
        #[cfg(feature = "tracing")]
        tracing::debug!(
            command = ?expected_command,
            message_id,
            credits = self.available_credits,
            status = response.header.status.name().unwrap_or("UNKNOWN_STATUS"),
            "completed SMB2 transaction"
        );
        Ok(response)
    }

    pub fn session_setup<A: SmbAuthProvider>(&mut self, server: &str, auth: &mut A) -> Result<u64> {
        let target = format!("cifs/{server}");
        #[cfg(feature = "tracing")]
        tracing::debug!(target = %target, "starting SMB2 session setup");
        let mut token = auth.init_context(&target)?;
        let mut session_id = 0;

        loop {
            let message_id = self.next_message_id;
            self.next_message_id = self.next_message_id.wrapping_add(1);
            let mut header = Smb2Header::request(Command::SessionSetup, message_id);
            header.session_id = session_id;
            header.credits = self.available_credits.max(1);
            let request = Smb2Packet {
                header,
                body: SessionSetupRequest::new(token).encode(),
            };
            let request_bytes = self.send_packet_bytes(&request)?;
            self.update_preauth_integrity_hash(&request_bytes);

            let (response, response_bytes) = self.recv_packet_bytes()?;
            self.update_preauth_integrity_hash(&response_bytes);
            if response.header.message_id != message_id {
                return Err(Error::InvalidPacket("SMB2 response message id mismatch"));
            }
            if response.header.command != Command::SessionSetup {
                return Err(Error::InvalidPacket("SMB2 response command mismatch"));
            }
            if session_id != 0 && response.header.session_id != session_id {
                return Err(Error::InvalidPacket("SMB2 response session id mismatch"));
            }

            self.available_credits = response.header.credits.max(1);
            session_id = response.header.session_id;
            self.session_id = session_id;

            match response.header.status {
                NtStatus::SUCCESS => {
                    let response = SessionSetupResponse::decode(&response.body)?;
                    if !response.security_buffer.is_empty() {
                        let _ = auth.step(&response.security_buffer)?;
                    }
                    #[cfg(feature = "tracing")]
                    tracing::debug!(session_id, "SMB2 session setup completed");
                    return Ok(session_id);
                }
                NtStatus::MORE_PROCESSING_REQUIRED => {
                    #[cfg(feature = "tracing")]
                    tracing::debug!(session_id, "SMB2 session setup requires another auth step");
                    let response = SessionSetupResponse::decode(&response.body)?;
                    token = auth.step(&response.security_buffer)?;
                }
                status => {
                    return Err(Error::Status {
                        command: Command::SessionSetup,
                        status,
                    })
                }
            }
        }
    }

    pub fn negotiate(&mut self, dialects: &[Dialect]) -> Result<NegotiateResponse> {
        #[cfg(feature = "tracing")]
        tracing::debug!(dialect_count = dialects.len(), "starting SMB2 negotiate");
        let request = NegotiateRequest::new(dialects.to_vec());
        if dialects.contains(&Dialect::Smb311) {
            self.preauth_integrity_hash = Some([0; 64]);
        }
        let response = self.transact(Command::Negotiate, request.packet(0))?;
        let response = NegotiateResponse::decode(&response.body)?;
        if response.dialect == Dialect::Smb311 {
            if !response.supports_preauth_sha512() {
                return Err(Error::InvalidPacket(
                    "SMB 3.1.1 requires SHA-512 preauth integrity",
                ));
            }
            if !response.supports_aes_cmac_signing() {
                return Err(Error::InvalidPacket("SMB 3.1.1 requires AES-CMAC signing"));
            }
            if response.supports_encryption() {
                return Err(Error::InvalidPacket(
                    "SMB 3.1.1 encryption is not supported yet",
                ));
            }
        }
        self.dialect = Some(response.dialect);
        self.max_transact_size = Some(response.max_transact_size);
        self.max_read_size = Some(response.max_read_size);
        self.max_write_size = Some(response.max_write_size);
        #[cfg(feature = "tracing")]
        tracing::debug!(
            dialect = ?response.dialect,
            max_read_size = response.max_read_size,
            max_write_size = response.max_write_size,
            max_transact_size = response.max_transact_size,
            "SMB2 negotiate completed"
        );
        Ok(response)
    }

    pub fn tree_connect_ipc(&mut self, server: &str) -> Result<u32> {
        #[cfg(feature = "tracing")]
        tracing::debug!(server = %server, "connecting SMB IPC$ tree");
        let request = TreeConnectRequest::ipc(server);
        let mut header = Smb2Header::request(Command::TreeConnect, 0);
        header.session_id = self.session_id;
        let response = self.transact(
            Command::TreeConnect,
            Smb2Packet {
                header,
                body: request.encode(),
            },
        )?;
        TreeConnectResponse::decode(&response.body)?;
        #[cfg(feature = "tracing")]
        tracing::debug!(tree_id = response.header.tree_id, "connected SMB IPC$ tree");
        Ok(response.header.tree_id)
    }

    pub fn create_named_pipe(&mut self, tree_id: u32, pipe: &str) -> Result<FileId> {
        #[cfg(feature = "tracing")]
        tracing::debug!(tree_id, pipe = %pipe, "opening SMB named pipe");
        let request = CreateRequest::named_pipe(pipe);
        let mut header = Smb2Header::request(Command::Create, 0);
        header.session_id = self.session_id;
        header.tree_id = tree_id;
        let response = self.transact(
            Command::Create,
            Smb2Packet {
                header,
                body: request.encode(),
            },
        )?;
        let file_id = CreateResponse::decode(&response.body)?.file_id;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            volatile_file_id = file_id.volatile,
            "opened SMB named pipe"
        );
        Ok(file_id)
    }

    pub fn open_named_pipe(mut self, server: &str, pipe: &str) -> Result<SmbNamedPipe<T>> {
        let tree_id = self.tree_connect_ipc(server)?;
        let file_id = self.create_named_pipe(tree_id, pipe)?;
        Ok(SmbNamedPipe::new(self, tree_id, file_id))
    }

    pub fn open_authenticated_named_pipe<A: SmbAuthProvider>(
        mut self,
        server: &str,
        pipe: &str,
        auth: &mut A,
        dialects: &[Dialect],
    ) -> Result<SmbNamedPipe<T>> {
        self.negotiate(dialects)?;
        self.session_setup(server, auth)?;
        if let Some(session_key) = auth.session_key()? {
            self.set_signing_key(session_key);
        }
        self.open_named_pipe(server, pipe)
    }

    pub fn read_pipe(&mut self, tree_id: u32, file_id: FileId, length: u32) -> Result<Vec<u8>> {
        if self.max_read_size.is_some_and(|max| length > max) {
            return Err(Error::InvalidPacket(
                "SMB2 read exceeds negotiated max read size",
            ));
        }
        let request = ReadRequest::new(file_id, length);
        let mut header = Smb2Header::request(Command::Read, 0);
        header.session_id = self.session_id;
        header.tree_id = tree_id;
        let response = self.transact_accepting(
            Command::Read,
            Smb2Packet {
                header,
                body: request.encode(),
            },
            &[NtStatus::SUCCESS, NtStatus::BUFFER_OVERFLOW],
        )?;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            requested_len = length,
            status = response.header.status.name().unwrap_or("UNKNOWN_STATUS"),
            "read SMB named pipe"
        );
        Ok(ReadResponse::decode(&response.body)?.data)
    }

    pub fn write_pipe(&mut self, tree_id: u32, file_id: FileId, bytes: &[u8]) -> Result<()> {
        if self
            .max_write_size
            .is_some_and(|max| bytes.len() > max as usize)
        {
            return Err(Error::InvalidPacket(
                "SMB2 write exceeds negotiated max write size",
            ));
        }
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            write_len = bytes.len(),
            "writing SMB named pipe"
        );
        let request = WriteRequest::new(file_id, bytes.to_vec());
        let mut header = Smb2Header::request(Command::Write, 0);
        header.session_id = self.session_id;
        header.tree_id = tree_id;
        let response = self.transact(
            Command::Write,
            Smb2Packet {
                header,
                body: request.encode(),
            },
        )?;
        let written = WriteResponse::decode(&response.body)?.count;
        if written != bytes.len() as u32 {
            return Err(Error::InvalidPacket("SMB2 write response count mismatch"));
        }
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            written,
            "wrote SMB named pipe"
        );
        Ok(())
    }

    pub fn transceive_pipe(
        &mut self,
        tree_id: u32,
        file_id: FileId,
        input: &[u8],
        max_output: u32,
    ) -> Result<Vec<u8>> {
        if self
            .max_transact_size
            .is_some_and(|max| input.len() > max as usize)
        {
            return Err(Error::InvalidPacket(
                "SMB2 IOCTL input exceeds negotiated max transact size",
            ));
        }
        if self.max_transact_size.is_some_and(|max| max_output > max) {
            return Err(Error::InvalidPacket(
                "SMB2 IOCTL output exceeds negotiated max transact size",
            ));
        }
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            input_len = input.len(),
            max_output,
            "transceiving SMB named pipe"
        );
        let request = IoctlRequest::pipe_transceive(file_id, input.to_vec(), max_output);
        let mut header = Smb2Header::request(Command::Ioctl, 0);
        header.session_id = self.session_id;
        header.tree_id = tree_id;
        let response = self.transact_accepting(
            Command::Ioctl,
            Smb2Packet {
                header,
                body: request.encode(),
            },
            &[NtStatus::SUCCESS, NtStatus::BUFFER_OVERFLOW],
        )?;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            output_len = response.body.len(),
            status = response.header.status.name().unwrap_or("UNKNOWN_STATUS"),
            "transceived SMB named pipe"
        );
        Ok(IoctlResponse::decode(&response.body)?.output)
    }

    pub fn close_pipe(&mut self, tree_id: u32, file_id: FileId) -> Result<()> {
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            "closing SMB named pipe"
        );
        let request = CloseRequest::new(file_id);
        let mut header = Smb2Header::request(Command::Close, 0);
        header.session_id = self.session_id;
        header.tree_id = tree_id;
        let response = self.transact(
            Command::Close,
            Smb2Packet {
                header,
                body: request.encode(),
            },
        )?;
        CloseResponse::decode(&response.body)?;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            tree_id,
            persistent_file_id = file_id.persistent,
            "closed SMB named pipe"
        );
        Ok(())
    }

    pub fn tree_disconnect(&mut self, tree_id: u32) -> Result<()> {
        #[cfg(feature = "tracing")]
        tracing::debug!(tree_id, "disconnecting SMB tree");
        let mut header = Smb2Header::request(Command::TreeDisconnect, 0);
        header.session_id = self.session_id;
        header.tree_id = tree_id;
        let response = self.transact(
            Command::TreeDisconnect,
            Smb2Packet {
                header,
                body: TreeDisconnectRequest.encode(),
            },
        )?;
        TreeDisconnectResponse::decode(&response.body)?;
        #[cfg(feature = "tracing")]
        tracing::debug!(tree_id, "disconnected SMB tree");
        Ok(())
    }

    pub fn logoff(&mut self) -> Result<()> {
        #[cfg(feature = "tracing")]
        tracing::debug!(session_id = self.session_id, "logging off SMB session");
        let mut header = Smb2Header::request(Command::Logoff, 0);
        header.session_id = self.session_id;
        let response = self.transact(
            Command::Logoff,
            Smb2Packet {
                header,
                body: LogoffRequest.encode(),
            },
        )?;
        LogoffResponse::decode(&response.body)?;
        self.session_id = 0;
        #[cfg(feature = "tracing")]
        tracing::debug!("logged off SMB session");
        Ok(())
    }
}

fn smb3_signing_key(session_key: &[u8]) -> Result<[u8; 16]> {
    let mut input = Vec::new();
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(b"SMB2AESCMAC\0");
    input.push(0);
    input.extend_from_slice(b"SmbSign\0");
    input.extend_from_slice(&128u32.to_be_bytes());

    let mut mac = Hmac::<Sha256>::new_from_slice(session_key)
        .map_err(|err| Error::Io(format!("SMB3 signing KDF failed: {err}")))?;
    mac.update(&input);
    let output = mac.finalize().into_bytes();
    let mut key = [0u8; 16];
    key.copy_from_slice(&output[..16]);
    Ok(key)
}

fn smb311_signing_key(session_key: &[u8], preauth_hash: &[u8; 64]) -> Result<[u8; 16]> {
    let mut input = Vec::new();
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(b"SMBSigningKey\0");
    input.push(0);
    input.extend_from_slice(preauth_hash);
    input.extend_from_slice(&128u32.to_be_bytes());

    let mut mac = Hmac::<Sha256>::new_from_slice(session_key)
        .map_err(|err| Error::Io(format!("SMB 3.1.1 signing KDF failed: {err}")))?;
    mac.update(&input);
    let output = mac.finalize().into_bytes();
    let mut key = [0u8; 16];
    key.copy_from_slice(&output[..16]);
    Ok(key)
}

fn update_preauth_hash(previous: [u8; 64], packet_bytes: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(previous);
    hasher.update(packet_bytes);
    hasher.finalize().into()
}

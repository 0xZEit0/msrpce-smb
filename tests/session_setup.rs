use std::collections::VecDeque;
use std::io::{Read, Write};

#[cfg(feature = "kerberos-gssapi")]
use msrpce_dcerpc::{
    AuthLevel, AuthMechanism, GssapiKerberosRpcAuthProvider, RpcAuthProvider, RpcAuthType,
};
#[cfg(feature = "ntlm-sspi")]
use msrpce_smb::NtlmAuthProvider;
use msrpce_smb::{
    Command, Error, NetBiosFrame, NtStatus, RawTokenAuthProvider, SessionSetupRequest,
    SessionSetupResponse, Smb2Header, Smb2Packet, Smb2Transport, SmbAuthProvider,
};

#[cfg(feature = "kerberos-gssapi")]
#[test]
fn gssapi_kerberos_provider_converts_smb_target_to_hostbased_service_name() {
    assert_eq!(
        msrpce_smb::GssapiKerberosAuthProvider::service_name_for_target("cifs/dc01.example.test"),
        "cifs@dc01.example.test"
    );
    assert_eq!(
        msrpce_smb::GssapiKerberosAuthProvider::service_name_for_target("cifs@dc01.example.test"),
        "cifs@dc01.example.test"
    );
}

#[cfg(feature = "kerberos-gssapi")]
#[test]
fn gssapi_kerberos_provider_can_override_service_principal() {
    let provider = msrpce_smb::GssapiKerberosAuthProvider::new()
        .unwrap()
        .with_service_principal("cifs@dc01.example.test");

    assert_eq!(provider.service_principal(), Some("cifs@dc01.example.test"));
}

#[test]
#[cfg(feature = "kerberos-gssapi")]
fn gssapi_kerberos_provider_exposes_rpc_auth_provider_metadata() {
    let provider = GssapiKerberosRpcAuthProvider::new().unwrap();

    assert_eq!(
        RpcAuthProvider::mechanism(&provider),
        AuthMechanism::Kerberos
    );
    assert_eq!(RpcAuthProvider::auth_level(&provider), AuthLevel::Connect);
    assert_eq!(
        RpcAuthProvider::auth_type(&provider),
        RpcAuthType::GssKerberos
    );
    assert_eq!(RpcAuthProvider::auth_context_id(&provider), 0);
}

struct MemoryStream {
    reads: VecDeque<Vec<u8>>,
    writes: Vec<Vec<u8>>,
}

impl MemoryStream {
    fn new(reads: Vec<Vec<u8>>) -> Self {
        Self {
            reads: reads.into(),
            writes: Vec::new(),
        }
    }
}

impl Read for MemoryStream {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(chunk) = self.reads.front_mut() else {
            return Ok(0);
        };
        let take = buffer.len().min(chunk.len());
        buffer[..take].copy_from_slice(&chunk[..take]);
        chunk.drain(..take);
        if chunk.is_empty() {
            self.reads.pop_front();
        }
        Ok(take)
    }
}

impl Write for MemoryStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.writes.push(bytes.to_vec());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct MockAuth {
    init_target: Option<String>,
    challenges: Vec<Vec<u8>>,
}

impl MockAuth {
    fn new() -> Self {
        Self {
            init_target: None,
            challenges: Vec::new(),
        }
    }
}

impl SmbAuthProvider for MockAuth {
    fn init_context(&mut self, target: &str) -> msrpce_smb::Result<Vec<u8>> {
        self.init_target = Some(target.to_string());
        Ok(vec![0x11, 0x22])
    }

    fn step(&mut self, challenge: &[u8]) -> msrpce_smb::Result<Vec<u8>> {
        self.challenges.push(challenge.to_vec());
        Ok(vec![0x33, 0x44])
    }
}

#[test]
fn session_setup_request_encodes_security_blob() {
    let request = SessionSetupRequest::new(vec![0xAA, 0xBB, 0xCC]);
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &25u16.to_le_bytes());
    assert_eq!(bytes[2], 0);
    assert_eq!(bytes[3], 1);
    assert_eq!(&bytes[12..14], &88u16.to_le_bytes());
    assert_eq!(&bytes[14..16], &3u16.to_le_bytes());
    assert_eq!(&bytes[24..27], &[0xAA, 0xBB, 0xCC]);
}

#[test]
fn session_setup_response_decodes_security_blob() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&9u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&72u16.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&[0xAA, 0xBB]);

    let response = SessionSetupResponse::decode(&bytes).unwrap();

    assert_eq!(response.session_flags, 0);
    assert_eq!(response.security_buffer, vec![0xAA, 0xBB]);
}

#[test]
fn session_setup_uses_external_auth_provider_token_loop() {
    let challenge = SessionSetupResponse {
        session_flags: 0,
        security_buffer: vec![0xAA],
    };
    let mut challenge_header = Smb2Header::request(Command::SessionSetup, 0);
    challenge_header.status = NtStatus::MORE_PROCESSING_REQUIRED;
    challenge_header.session_id = 0x1122;
    let final_response = SessionSetupResponse {
        session_flags: 0,
        security_buffer: Vec::new(),
    };
    let mut final_header = Smb2Header::request(Command::SessionSetup, 1);
    final_header.session_id = 0x1122;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: challenge_header,
                body: challenge.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: final_header,
                body: final_response.encode(),
            }
            .encode(),
        ),
    ]);
    let mut transport = Smb2Transport::new(stream);
    let mut auth = MockAuth::new();

    let session_id = transport
        .session_setup("dc01.example.test", &mut auth)
        .unwrap();

    assert_eq!(session_id, 0x1122);
    assert_eq!(auth.init_target.as_deref(), Some("cifs/dc01.example.test"));
    assert_eq!(auth.challenges, vec![vec![0xAA]]);
    assert_eq!(transport.stream().writes.len(), 2);

    let first_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let first = Smb2Packet::decode(&transport.stream().writes[0][4..4 + first_len]).unwrap();
    assert_eq!(first.header.command, Command::SessionSetup);
    assert_eq!(
        SessionSetupRequest::decode(&first.body)
            .unwrap()
            .security_buffer,
        vec![0x11, 0x22]
    );

    let second_len = NetBiosFrame::payload_length(&transport.stream().writes[1][..4]).unwrap();
    let second = Smb2Packet::decode(&transport.stream().writes[1][4..4 + second_len]).unwrap();
    assert_eq!(second.header.session_id, 0x1122);
    assert_eq!(
        SessionSetupRequest::decode(&second.body)
            .unwrap()
            .security_buffer,
        vec![0x33, 0x44]
    );
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn ntlm_auth_provider_generates_initial_ntlmssp_token() {
    let mut auth = NtlmAuthProvider::new("LAB", "Administrator", "Password1").unwrap();

    let token = auth.init_context("cifs/DC01").unwrap();

    assert!(token.starts_with(b"NTLMSSP\0"));
}

#[test]
fn raw_token_auth_provider_replays_external_tokens_and_session_key() {
    let challenge = SessionSetupResponse {
        session_flags: 0,
        security_buffer: vec![0xAA],
    };
    let mut challenge_header = Smb2Header::request(Command::SessionSetup, 0);
    challenge_header.status = NtStatus::MORE_PROCESSING_REQUIRED;
    challenge_header.session_id = 0x1122;
    let final_response = SessionSetupResponse {
        session_flags: 0,
        security_buffer: Vec::new(),
    };
    let mut final_header = Smb2Header::request(Command::SessionSetup, 1);
    final_header.session_id = 0x1122;
    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: challenge_header,
                body: challenge.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: final_header,
                body: final_response.encode(),
            }
            .encode(),
        ),
    ]);
    let mut transport = Smb2Transport::new(stream);
    let mut auth = RawTokenAuthProvider::new(vec![0x11, 0x22], vec![vec![0x33, 0x44]])
        .with_session_key(vec![0x55; 16]);

    let session_id = transport
        .session_setup("dc01.example.test", &mut auth)
        .unwrap();

    assert_eq!(session_id, 0x1122);
    assert_eq!(auth.session_key().unwrap(), Some(vec![0x55; 16]));
    let first_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let first = Smb2Packet::decode(&transport.stream().writes[0][4..4 + first_len]).unwrap();
    assert_eq!(
        SessionSetupRequest::decode(&first.body)
            .unwrap()
            .security_buffer,
        vec![0x11, 0x22]
    );
    let second_len = NetBiosFrame::payload_length(&transport.stream().writes[1][..4]).unwrap();
    let second = Smb2Packet::decode(&transport.stream().writes[1][4..4 + second_len]).unwrap();
    assert_eq!(
        SessionSetupRequest::decode(&second.body)
            .unwrap()
            .security_buffer,
        vec![0x33, 0x44]
    );
}

#[test]
fn session_setup_rejects_non_success_status() {
    let mut header = Smb2Header::request(Command::SessionSetup, 0);
    header.status = NtStatus::ACCESS_DENIED;
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(
        &Smb2Packet {
            header,
            body: Vec::new(),
        }
        .encode(),
    )]);
    let mut transport = Smb2Transport::new(stream);
    let mut auth = MockAuth::new();

    assert_eq!(
        transport
            .session_setup("dc01.example.test", &mut auth)
            .unwrap_err(),
        Error::Status {
            command: Command::SessionSetup,
            status: NtStatus::ACCESS_DENIED,
        }
    );
}

#[test]
fn session_setup_rejects_session_id_change_after_challenge() {
    let challenge = SessionSetupResponse {
        session_flags: 0,
        security_buffer: vec![0xAA],
    };
    let mut challenge_header = Smb2Header::request(Command::SessionSetup, 0);
    challenge_header.status = NtStatus::MORE_PROCESSING_REQUIRED;
    challenge_header.session_id = 0x1122;
    let final_response = SessionSetupResponse {
        session_flags: 0,
        security_buffer: Vec::new(),
    };
    let mut final_header = Smb2Header::request(Command::SessionSetup, 1);
    final_header.session_id = 0x9999;
    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: challenge_header,
                body: challenge.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: final_header,
                body: final_response.encode(),
            }
            .encode(),
        ),
    ]);
    let mut transport = Smb2Transport::new(stream);
    let mut auth = MockAuth::new();

    let err = transport
        .session_setup("dc01.example.test", &mut auth)
        .unwrap_err();

    assert_eq!(
        err,
        Error::InvalidPacket("SMB2 response session id mismatch")
    );
}

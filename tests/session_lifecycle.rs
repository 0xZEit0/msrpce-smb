use std::collections::VecDeque;
use std::io::{Read, Write};

use hmac::{Hmac, KeyInit, Mac};
use msrpce_smb::{
    CloseResponse, Command, CreateResponse, Dialect, Error, FileId, LogoffRequest, LogoffResponse,
    NetBiosFrame, RawTokenAuthProvider, SessionSetupResponse, SigningPolicy, Smb2Header,
    Smb2Packet, Smb2Transport, SmbAuthProvider, SmbNamedPipeClient, TreeConnectResponse,
    TreeDisconnectRequest, TreeDisconnectResponse,
};
use sha2::Sha256;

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

fn file_id() -> FileId {
    FileId {
        persistent: 0xAA,
        volatile: 0xBB,
    }
}

fn smb2_signature(session_key: &[u8], packet: &Smb2Packet) -> [u8; 16] {
    let mut unsigned = packet.clone();
    unsigned.header.signature = [0; 16];
    let mut mac = Hmac::<Sha256>::new_from_slice(session_key).unwrap();
    mac.update(&unsigned.encode());
    let signature = mac.finalize().into_bytes();
    let mut out = [0; 16];
    out.copy_from_slice(&signature[..16]);
    out
}

fn signed_response(session_key: &[u8], mut packet: Smb2Packet) -> Smb2Packet {
    packet.header.flags |= 0x0000_0008;
    packet.header.signature = smb2_signature(session_key, &packet);
    packet
}

struct OneShotAuth;

impl SmbAuthProvider for OneShotAuth {
    fn init_context(&mut self, target: &str) -> msrpce_smb::Result<Vec<u8>> {
        assert_eq!(target, "cifs/dc01.example.test");
        Ok(vec![0xAA])
    }

    fn step(&mut self, _challenge: &[u8]) -> msrpce_smb::Result<Vec<u8>> {
        panic!("single-leg auth should not request another token")
    }
}

fn negotiate_response_body(dialect: Dialect) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&65u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&(dialect as u16).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&[0x11; 16]);
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    body.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    body.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&64u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body
}

#[test]
fn tree_disconnect_and_logoff_requests_use_four_byte_bodies() {
    assert_eq!(TreeDisconnectRequest.encode(), vec![4, 0, 0, 0]);
    assert_eq!(LogoffRequest.encode(), vec![4, 0, 0, 0]);
}

#[test]
fn tree_disconnect_and_logoff_use_session_and_tree_ids() {
    let mut disconnect_header = Smb2Header::request(Command::TreeDisconnect, 0);
    disconnect_header.session_id = 0x1122;
    disconnect_header.tree_id = 0x3344;
    let mut logoff_header = Smb2Header::request(Command::Logoff, 1);
    logoff_header.session_id = 0x1122;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: disconnect_header,
                body: TreeDisconnectResponse.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: logoff_header,
                body: LogoffResponse.encode(),
            }
            .encode(),
        ),
    ]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);

    transport.tree_disconnect(0x3344).unwrap();
    transport.logoff().unwrap();

    let disconnect_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let disconnect_packet =
        Smb2Packet::decode(&transport.stream().writes[0][4..4 + disconnect_len]).unwrap();
    assert_eq!(disconnect_packet.header.command, Command::TreeDisconnect);
    assert_eq!(disconnect_packet.header.session_id, 0x1122);
    assert_eq!(disconnect_packet.header.tree_id, 0x3344);

    let logoff_len = NetBiosFrame::payload_length(&transport.stream().writes[1][..4]).unwrap();
    let logoff_packet =
        Smb2Packet::decode(&transport.stream().writes[1][4..4 + logoff_len]).unwrap();
    assert_eq!(logoff_packet.header.command, Command::Logoff);
    assert_eq!(logoff_packet.header.session_id, 0x1122);
    assert_eq!(logoff_packet.header.tree_id, 0);
}

#[test]
fn named_pipe_shutdown_closes_pipe_disconnects_tree_and_logs_off() {
    let mut close_header = Smb2Header::request(Command::Close, 0);
    close_header.session_id = 0x1122;
    close_header.tree_id = 0x3344;
    let mut disconnect_header = Smb2Header::request(Command::TreeDisconnect, 1);
    disconnect_header.session_id = 0x1122;
    disconnect_header.tree_id = 0x3344;
    let mut logoff_header = Smb2Header::request(Command::Logoff, 2);
    logoff_header.session_id = 0x1122;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: close_header,
                body: CloseResponse.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: disconnect_header,
                body: TreeDisconnectResponse.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: logoff_header,
                body: LogoffResponse.encode(),
            }
            .encode(),
        ),
    ]);
    let transport = Smb2Transport::new(stream).with_session_id(0x1122);
    let pipe = msrpce_smb::SmbNamedPipe::new(transport, 0x3344, file_id());

    let transport = pipe.shutdown().unwrap();

    assert_eq!(transport.stream().writes.len(), 3);
    let commands = transport
        .stream()
        .writes
        .iter()
        .map(|frame| {
            let len = NetBiosFrame::payload_length(&frame[..4]).unwrap();
            Smb2Packet::decode(&frame[4..4 + len])
                .unwrap()
                .header
                .command
        })
        .collect::<Vec<_>>();
    assert_eq!(
        commands,
        vec![Command::Close, Command::TreeDisconnect, Command::Logoff]
    );
}

#[test]
fn negotiate_rejects_smb311_without_preauth_context() {
    let mut negotiate_header = Smb2Header::request(Command::Negotiate, 0);
    negotiate_header.credits = 1;
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(
        &Smb2Packet {
            header: negotiate_header,
            body: negotiate_response_body(Dialect::Smb311),
        }
        .encode(),
    )]);
    let mut transport = Smb2Transport::new(stream);

    let err = transport.negotiate(&[Dialect::Smb311]).unwrap_err();

    assert!(matches!(
        err,
        Error::InvalidPacket("SMB 3.1.1 requires SHA-512 preauth integrity")
    ));
}

#[test]
fn open_named_pipe_connects_ipc_and_returns_rpc_ready_pipe() {
    let tree_response = TreeConnectResponse {
        share_type: 1,
        share_flags: 0,
        capabilities: 0,
        maximal_access: 0x001F_01FF,
    };
    let mut tree_header = Smb2Header::request(Command::TreeConnect, 0);
    tree_header.session_id = 0x1122;
    tree_header.tree_id = 0x3344;

    let create_response = CreateResponse { file_id: file_id() };
    let mut create_header = Smb2Header::request(Command::Create, 1);
    create_header.session_id = 0x1122;
    create_header.tree_id = 0x3344;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: tree_header,
                body: tree_response.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: create_header,
                body: create_response.encode(),
            }
            .encode(),
        ),
    ]);
    let transport = Smb2Transport::new(stream).with_session_id(0x1122);

    let pipe = transport
        .open_named_pipe("dc01.example.test", "lsarpc")
        .unwrap();

    assert_eq!(pipe.tree_id(), 0x3344);
    assert_eq!(pipe.file_id(), file_id());
    assert_eq!(pipe.transport().stream().writes.len(), 2);
}

#[test]
fn open_authenticated_named_pipe_negotiates_authenticates_and_opens_pipe() {
    let mut negotiate_header = Smb2Header::request(Command::Negotiate, 0);
    negotiate_header.credits = 3;
    let mut session_header = Smb2Header::request(Command::SessionSetup, 1);
    session_header.session_id = 0x1122;
    let mut tree_header = Smb2Header::request(Command::TreeConnect, 2);
    tree_header.session_id = 0x1122;
    tree_header.tree_id = 0x3344;
    let mut create_header = Smb2Header::request(Command::Create, 3);
    create_header.session_id = 0x1122;
    create_header.tree_id = 0x3344;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: negotiate_header,
                body: negotiate_response_body(Dialect::Smb302),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: session_header,
                body: SessionSetupResponse {
                    session_flags: 0,
                    security_buffer: Vec::new(),
                }
                .encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: tree_header,
                body: TreeConnectResponse {
                    share_type: 1,
                    share_flags: 0,
                    capabilities: 0,
                    maximal_access: 0x001F_01FF,
                }
                .encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: create_header,
                body: CreateResponse { file_id: file_id() }.encode(),
            }
            .encode(),
        ),
    ]);
    let transport = Smb2Transport::new(stream);
    let mut auth = OneShotAuth;

    let pipe = transport
        .open_authenticated_named_pipe(
            "dc01.example.test",
            "lsarpc",
            &mut auth,
            &[Dialect::Smb202, Dialect::Smb302],
        )
        .unwrap();

    assert_eq!(pipe.tree_id(), 0x3344);
    assert_eq!(pipe.file_id(), file_id());
    assert_eq!(pipe.transport().stream().writes.len(), 4);
}

#[test]
fn open_authenticated_named_pipe_enables_signing_from_auth_session_key() {
    let session_key = [0x44; 16];
    let mut negotiate_header = Smb2Header::request(Command::Negotiate, 0);
    negotiate_header.credits = 3;
    let mut session_header = Smb2Header::request(Command::SessionSetup, 1);
    session_header.session_id = 0x1122;
    let mut tree_header = Smb2Header::request(Command::TreeConnect, 2);
    tree_header.session_id = 0x1122;
    tree_header.tree_id = 0x3344;
    let mut create_header = Smb2Header::request(Command::Create, 3);
    create_header.session_id = 0x1122;
    create_header.tree_id = 0x3344;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: negotiate_header,
                body: negotiate_response_body(Dialect::Smb202),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: session_header,
                body: SessionSetupResponse {
                    session_flags: 0,
                    security_buffer: Vec::new(),
                }
                .encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &signed_response(
                &session_key,
                Smb2Packet {
                    header: tree_header,
                    body: TreeConnectResponse {
                        share_type: 1,
                        share_flags: 0,
                        capabilities: 0,
                        maximal_access: 0x001F_01FF,
                    }
                    .encode(),
                },
            )
            .encode(),
        ),
        NetBiosFrame::encode(
            &signed_response(
                &session_key,
                Smb2Packet {
                    header: create_header,
                    body: CreateResponse { file_id: file_id() }.encode(),
                },
            )
            .encode(),
        ),
    ]);
    let transport = Smb2Transport::new(stream);
    let mut auth =
        RawTokenAuthProvider::new(vec![0xAA], Vec::new()).with_session_key(session_key.to_vec());

    let pipe = transport
        .open_authenticated_named_pipe("dc01.example.test", "lsarpc", &mut auth, &[Dialect::Smb202])
        .unwrap();

    let tree_len = NetBiosFrame::payload_length(&pipe.transport().stream().writes[2][..4]).unwrap();
    let tree_request =
        Smb2Packet::decode(&pipe.transport().stream().writes[2][4..4 + tree_len]).unwrap();
    assert_eq!(tree_request.header.flags & 0x0000_0008, 0x0000_0008);
    assert_ne!(tree_request.header.signature, [0; 16]);
}

#[test]
fn named_pipe_client_builder_opens_pipe_without_hardcoding_rpc_interface() {
    let mut negotiate_header = Smb2Header::request(Command::Negotiate, 0);
    negotiate_header.credits = 3;
    let mut session_header = Smb2Header::request(Command::SessionSetup, 1);
    session_header.session_id = 0x1122;
    let mut tree_header = Smb2Header::request(Command::TreeConnect, 2);
    tree_header.session_id = 0x1122;
    tree_header.tree_id = 0x3344;
    let mut create_header = Smb2Header::request(Command::Create, 3);
    create_header.session_id = 0x1122;
    create_header.tree_id = 0x3344;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: negotiate_header,
                body: negotiate_response_body(Dialect::Smb302),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: session_header,
                body: SessionSetupResponse {
                    session_flags: 0,
                    security_buffer: Vec::new(),
                }
                .encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: tree_header,
                body: TreeConnectResponse {
                    share_type: 1,
                    share_flags: 0,
                    capabilities: 0,
                    maximal_access: 0x001F_01FF,
                }
                .encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: create_header,
                body: CreateResponse { file_id: file_id() }.encode(),
            }
            .encode(),
        ),
    ]);
    let transport = Smb2Transport::new(stream);
    let mut auth = OneShotAuth;

    let pipe = SmbNamedPipeClient::builder()
        .server("dc01.example.test")
        .pipe("samr")
        .dialects([Dialect::Smb202, Dialect::Smb302])
        .connect_with_auth_provider(transport, &mut auth)
        .unwrap();

    assert_eq!(pipe.tree_id(), 0x3344);
    assert_eq!(pipe.file_id(), file_id());
    assert_eq!(pipe.transport().stream().writes.len(), 4);
    let create_len =
        NetBiosFrame::payload_length(&pipe.transport().stream().writes[3][..4]).unwrap();
    let create_packet =
        Smb2Packet::decode(&pipe.transport().stream().writes[3][4..4 + create_len]).unwrap();
    assert_eq!(create_packet.header.command, Command::Create);
    let expected_pipe = "samr"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    assert!(create_packet
        .body
        .windows(expected_pipe.len())
        .any(|window| window == expected_pipe));
}

#[test]
fn named_pipe_client_builder_can_require_signing_session_key() {
    let mut negotiate_header = Smb2Header::request(Command::Negotiate, 0);
    negotiate_header.credits = 3;
    let mut session_header = Smb2Header::request(Command::SessionSetup, 1);
    session_header.session_id = 0x1122;
    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: negotiate_header,
                body: negotiate_response_body(Dialect::Smb302),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: session_header,
                body: SessionSetupResponse {
                    session_flags: 0,
                    security_buffer: Vec::new(),
                }
                .encode(),
            }
            .encode(),
        ),
    ]);
    let transport = Smb2Transport::new(stream);
    let mut auth = OneShotAuth;

    let err = match SmbNamedPipeClient::builder()
        .server("dc01.example.test")
        .pipe("samr")
        .signing_policy(SigningPolicy::Required)
        .connect_with_auth_provider(transport, &mut auth)
    {
        Ok(_) => panic!("required signing without a session key must fail"),
        Err(err) => err,
    };

    assert_eq!(
        err,
        Error::InvalidPacket("SMB signing is required but auth provider returned no session key")
    );
}

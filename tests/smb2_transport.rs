use std::collections::VecDeque;
use std::io::{Read, Write};

use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, KeyInit, Mac};
use msrpce_smb::{
    Command, Dialect, Error, NegotiateContext, NetBiosFrame, NtStatus, Smb2Header, Smb2Packet,
    Smb2Transport,
};
use sha2::Sha256;
use sha2::{Digest, Sha512};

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

fn smb311_signing_key(session_key: &[u8], preauth_hash: &[u8; 64]) -> [u8; 16] {
    let mut input = Vec::new();
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(b"SMBSigningKey\0");
    input.push(0);
    input.extend_from_slice(preauth_hash);
    input.extend_from_slice(&128u32.to_be_bytes());
    let mut mac = Hmac::<Sha256>::new_from_slice(session_key).unwrap();
    mac.update(&input);
    let output = mac.finalize().into_bytes();
    let mut key = [0; 16];
    key.copy_from_slice(&output[..16]);
    key
}

fn smb311_signature(session_key: &[u8], preauth_hash: &[u8; 64], packet: &Smb2Packet) -> [u8; 16] {
    let mut unsigned = packet.clone();
    unsigned.header.signature = [0; 16];
    let signing_key = smb311_signing_key(session_key, preauth_hash);
    let mut mac = Cmac::<Aes128>::new_from_slice(&signing_key).unwrap();
    mac.update(&unsigned.encode());
    let signature = mac.finalize().into_bytes();
    let mut out = [0; 16];
    out.copy_from_slice(&signature);
    out
}

fn update_preauth_hash(previous: [u8; 64], packet_bytes: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(previous);
    hasher.update(packet_bytes);
    hasher.finalize().into()
}

fn signed_response(session_key: &[u8], mut packet: Smb2Packet) -> Smb2Packet {
    packet.header.flags |= 0x0000_0008;
    packet.header.signature = smb2_signature(session_key, &packet);
    packet
}

fn smb311_negotiate_response_body(include_encryption: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&65u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&(Dialect::Smb311 as u16).to_le_bytes());
    body.extend_from_slice(&(if include_encryption { 3u16 } else { 2u16 }).to_le_bytes());
    body.extend_from_slice(&[0x11; 16]);
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0x1000u32.to_le_bytes());
    body.extend_from_slice(&0x2000u32.to_le_bytes());
    body.extend_from_slice(&0x3000u32.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&128u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&128u32.to_le_bytes());
    body.resize(64, 0);
    body.extend_from_slice(&NegotiateContext::preauth_sha512(Vec::new()).encode());
    body.extend_from_slice(&NegotiateContext::signing_aes_cmac().encode());
    if include_encryption {
        body.extend_from_slice(&NegotiateContext::encryption_aes128_ccm().encode());
    }
    body
}

#[test]
fn transport_sends_direct_tcp_framed_packet() {
    let stream = MemoryStream::new(Vec::new());
    let mut transport = Smb2Transport::new(stream);
    let packet = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: vec![1, 2, 3],
    };

    transport.send_packet(&packet).unwrap();

    assert_eq!(
        transport.stream().writes,
        vec![NetBiosFrame::encode(&packet.encode())]
    );
}

#[test]
fn transport_signs_packets_when_session_key_is_configured() {
    let stream = MemoryStream::new(Vec::new());
    let mut transport = Smb2Transport::new(stream);
    transport.set_signing_key(vec![0x11; 16]);
    let packet = Smb2Packet {
        header: Smb2Header::request(Command::TreeConnect, 0),
        body: vec![1, 2, 3],
    };

    transport.send_packet(&packet).unwrap();

    let payload_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let sent = Smb2Packet::decode(&transport.stream().writes[0][4..4 + payload_len]).unwrap();
    assert_eq!(sent.header.flags & 0x0000_0008, 0x0000_0008);
    assert_ne!(sent.header.signature, [0; 16]);
}

#[test]
fn transport_accepts_signed_response_when_session_key_is_configured() {
    let session_key = [0x22; 16];
    let response = signed_response(
        &session_key,
        Smb2Packet {
            header: Smb2Header::request(Command::TreeConnect, 0),
            body: vec![0x10],
        },
    );
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);
    transport.set_signing_key(session_key.to_vec());
    let request = Smb2Packet {
        header: Smb2Header::request(Command::TreeConnect, 0),
        body: vec![0x20],
    };

    let response = transport.transact(Command::TreeConnect, request).unwrap();

    assert_eq!(response.body, vec![0x10]);
}

#[test]
fn transport_rejects_response_with_invalid_signature() {
    let session_key = [0x22; 16];
    let mut response = signed_response(
        &session_key,
        Smb2Packet {
            header: Smb2Header::request(Command::TreeConnect, 0),
            body: vec![0x10],
        },
    );
    response.header.signature[0] ^= 0xFF;
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);
    transport.set_signing_key(session_key.to_vec());
    let request = Smb2Packet {
        header: Smb2Header::request(Command::TreeConnect, 0),
        body: vec![0x20],
    };

    let err = transport
        .transact(Command::TreeConnect, request)
        .unwrap_err();

    assert_eq!(
        err,
        Error::InvalidPacket("SMB2 response signature mismatch")
    );
}

#[test]
fn transport_rejects_unsigned_response_when_session_key_is_configured() {
    let response = Smb2Packet {
        header: Smb2Header::request(Command::TreeConnect, 0),
        body: vec![0x10],
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);
    transport.set_signing_key(vec![0x22; 16]);
    let request = Smb2Packet {
        header: Smb2Header::request(Command::TreeConnect, 0),
        body: vec![0x20],
    };

    let err = transport
        .transact(Command::TreeConnect, request)
        .unwrap_err();

    assert_eq!(err, Error::InvalidPacket("SMB2 response is not signed"));
}

#[test]
fn transport_receives_direct_tcp_framed_packet() {
    let packet = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 9),
        body: vec![0xAA, 0xBB],
    };
    let frame = NetBiosFrame::encode(&packet.encode());
    let stream = MemoryStream::new(vec![
        frame[..2].to_vec(),
        frame[2..7].to_vec(),
        frame[7..].to_vec(),
    ]);
    let mut transport = Smb2Transport::new(stream);

    assert_eq!(transport.recv_packet().unwrap(), packet);
}

#[test]
fn transport_transact_assigns_message_id_and_tracks_credits() {
    let mut response_header = Smb2Header::request(Command::Negotiate, 0);
    response_header.credits = 7;
    let response = Smb2Packet {
        header: response_header,
        body: vec![0x10],
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);
    let request = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 99),
        body: vec![0x20],
    };

    let response = transport.transact(Command::Negotiate, request).unwrap();

    assert_eq!(response.body, vec![0x10]);
    assert_eq!(transport.next_message_id(), 1);
    assert_eq!(transport.available_credits(), 7);
    let sent_payload_len =
        NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let sent = Smb2Packet::decode(&transport.stream().writes[0][4..4 + sent_payload_len]).unwrap();
    assert_eq!(sent.header.message_id, 0);
}

#[test]
fn transport_rejects_error_status() {
    let mut response_header = Smb2Header::request(Command::Negotiate, 0);
    response_header.status = NtStatus::ACCESS_DENIED;
    let response = Smb2Packet {
        header: response_header,
        body: Vec::new(),
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);
    let request = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: Vec::new(),
    };

    assert_eq!(
        transport.transact(Command::Negotiate, request).unwrap_err(),
        Error::Status {
            command: Command::Negotiate,
            status: NtStatus::ACCESS_DENIED,
        }
    );
}

#[test]
fn transport_rejects_response_session_id_mismatch() {
    let mut response_header = Smb2Header::request(Command::Write, 0);
    response_header.session_id = 0x9999;
    response_header.tree_id = 0x3344;
    let response = Smb2Packet {
        header: response_header,
        body: Vec::new(),
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);
    let mut request_header = Smb2Header::request(Command::Write, 0);
    request_header.session_id = 0x1122;
    request_header.tree_id = 0x3344;

    let err = transport
        .transact(
            Command::Write,
            Smb2Packet {
                header: request_header,
                body: Vec::new(),
            },
        )
        .unwrap_err();

    assert_eq!(
        err,
        Error::InvalidPacket("SMB2 response session id mismatch")
    );
}

#[test]
fn transport_rejects_response_tree_id_mismatch_for_tree_bound_requests() {
    let mut response_header = Smb2Header::request(Command::Read, 0);
    response_header.session_id = 0x1122;
    response_header.tree_id = 0x9999;
    let response = Smb2Packet {
        header: response_header,
        body: Vec::new(),
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);
    let mut request_header = Smb2Header::request(Command::Read, 0);
    request_header.session_id = 0x1122;
    request_header.tree_id = 0x3344;

    let err = transport
        .transact(
            Command::Read,
            Smb2Packet {
                header: request_header,
                body: Vec::new(),
            },
        )
        .unwrap_err();

    assert_eq!(err, Error::InvalidPacket("SMB2 response tree id mismatch"));
}

#[test]
fn transport_negotiate_sends_dialects_and_decodes_selected_dialect() {
    let mut body = Vec::new();
    body.extend_from_slice(&65u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&(Dialect::Smb302 as u16).to_le_bytes());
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

    let response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body,
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);

    let response = transport
        .negotiate(&[Dialect::Smb202, Dialect::Smb302])
        .unwrap();

    assert_eq!(response.dialect, Dialect::Smb302);
    let sent_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let sent = Smb2Packet::decode(&transport.stream().writes[0][4..4 + sent_len]).unwrap();
    assert_eq!(sent.header.command, Command::Negotiate);
    assert_eq!(&sent.body[36..38], &(Dialect::Smb202 as u16).to_le_bytes());
    assert_eq!(&sent.body[38..40], &(Dialect::Smb302 as u16).to_le_bytes());
}

#[test]
fn transport_negotiate_accepts_smb311_without_encryption_requirement() {
    let response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: smb311_negotiate_response_body(false),
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);

    let response = transport
        .negotiate(&[Dialect::Smb302, Dialect::Smb311])
        .unwrap();

    assert_eq!(response.dialect, Dialect::Smb311);
    assert_eq!(transport.max_transact_size(), Some(0x1000));
    assert!(transport.preauth_integrity_hash().is_some());
}

#[test]
fn transport_tracks_smb311_preauth_hash_over_negotiate_exchange() {
    let response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: smb311_negotiate_response_body(false),
    };
    let response_bytes = response.encode();
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response_bytes)]);
    let mut transport = Smb2Transport::new(stream);

    transport.negotiate(&[Dialect::Smb311]).unwrap();

    let sent_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let sent_bytes = &transport.stream().writes[0][4..4 + sent_len];
    let expected = update_preauth_hash(update_preauth_hash([0; 64], sent_bytes), &response_bytes);
    assert_eq!(transport.preauth_integrity_hash(), Some(expected));
}

#[test]
fn transport_negotiate_rejects_smb311_encryption_until_supported() {
    let response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: smb311_negotiate_response_body(true),
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);

    let err = transport.negotiate(&[Dialect::Smb311]).unwrap_err();

    assert_eq!(
        err,
        Error::InvalidPacket("SMB 3.1.1 encryption is not supported yet")
    );
}

#[test]
fn transport_signs_smb311_packets_with_derived_signing_key() {
    let negotiate_response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: smb311_negotiate_response_body(false),
    };
    let tree_response = Smb2Packet {
        header: Smb2Header::request(Command::TreeConnect, 1),
        body: vec![0x10],
    };
    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(&negotiate_response.encode()),
        NetBiosFrame::encode(&tree_response.encode()),
    ]);
    let mut transport = Smb2Transport::new(stream);
    transport.negotiate(&[Dialect::Smb311]).unwrap();
    let preauth_hash = transport.preauth_integrity_hash().unwrap();
    transport.set_signing_key(vec![0x44; 16]);

    let err = transport
        .transact(
            Command::TreeConnect,
            Smb2Packet {
                header: Smb2Header::request(Command::TreeConnect, 0),
                body: vec![0x20],
            },
        )
        .unwrap_err();

    assert_eq!(err, Error::InvalidPacket("SMB2 response is not signed"));
    let signed_len = NetBiosFrame::payload_length(&transport.stream().writes[1][..4]).unwrap();
    let signed = Smb2Packet::decode(&transport.stream().writes[1][4..4 + signed_len]).unwrap();
    assert_eq!(
        signed.header.signature,
        smb311_signature(&[0x44; 16], &preauth_hash, &signed)
    );
}

#[test]
fn transport_tracks_negotiated_io_limits() {
    let mut body = Vec::new();
    body.extend_from_slice(&65u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&(Dialect::Smb302 as u16).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&[0x11; 16]);
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0x1000u32.to_le_bytes());
    body.extend_from_slice(&0x2000u32.to_le_bytes());
    body.extend_from_slice(&0x3000u32.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&64u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    let response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body,
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream);

    transport.negotiate(&[Dialect::Smb302]).unwrap();

    assert_eq!(transport.max_transact_size(), Some(0x1000));
    assert_eq!(transport.max_read_size(), Some(0x2000));
    assert_eq!(transport.max_write_size(), Some(0x3000));
}

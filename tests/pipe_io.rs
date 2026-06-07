use std::collections::VecDeque;
use std::io::{Read, Write};

use msrpce_smb::{
    CloseRequest, CloseResponse, Command, Dialect, FileId, IoctlRequest, IoctlResponse,
    NetBiosFrame, NtStatus, ReadRequest, ReadResponse, Smb2Header, Smb2Packet, Smb2Transport,
    WriteRequest, WriteResponse,
};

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

#[test]
fn read_request_encodes_file_id_and_length() {
    let request = ReadRequest::new(file_id(), 1024);
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &49u16.to_le_bytes());
    assert_eq!(&bytes[4..8], &1024u32.to_le_bytes());
    assert_eq!(&bytes[16..24], &0xAAu64.to_le_bytes());
    assert_eq!(&bytes[24..32], &0xBBu64.to_le_bytes());
    assert_eq!(bytes.len(), 49);
}

#[test]
fn write_request_encodes_data_buffer() {
    let request = WriteRequest::new(file_id(), vec![1, 2, 3]);
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &49u16.to_le_bytes());
    assert_eq!(&bytes[2..4], &112u16.to_le_bytes());
    assert_eq!(&bytes[4..8], &3u32.to_le_bytes());
    assert_eq!(&bytes[16..24], &0xAAu64.to_le_bytes());
    assert_eq!(&bytes[24..32], &0xBBu64.to_le_bytes());
    assert_eq!(&bytes[48..51], &[1, 2, 3]);
}

#[test]
fn close_request_encodes_file_id() {
    let request = CloseRequest::new(file_id());
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &24u16.to_le_bytes());
    assert_eq!(&bytes[8..16], &0xAAu64.to_le_bytes());
    assert_eq!(&bytes[16..24], &0xBBu64.to_le_bytes());
}

#[test]
fn ioctl_pipe_transceive_request_encodes_file_id_and_rpc_payload() {
    let request = IoctlRequest::pipe_transceive(file_id(), vec![1, 2, 3], 4280);
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &57u16.to_le_bytes());
    assert_eq!(&bytes[4..8], &0x0011_C017u32.to_le_bytes());
    assert_eq!(&bytes[8..16], &0xAAu64.to_le_bytes());
    assert_eq!(&bytes[16..24], &0xBBu64.to_le_bytes());
    assert_eq!(&bytes[24..28], &120u32.to_le_bytes());
    assert_eq!(&bytes[28..32], &3u32.to_le_bytes());
    assert_eq!(&bytes[44..48], &4280u32.to_le_bytes());
    assert_eq!(&bytes[48..52], &1u32.to_le_bytes());
    assert_eq!(&bytes[56..59], &[1, 2, 3]);
}

#[test]
fn ioctl_response_decodes_output_data() {
    let response = IoctlResponse {
        output: vec![0xAA, 0xBB],
    };

    assert_eq!(
        IoctlResponse::decode(&response.encode()).unwrap().output,
        vec![0xAA, 0xBB]
    );
}

#[test]
fn pipe_read_write_close_use_tree_and_file_ids() {
    let read_response = ReadResponse {
        data: vec![0x10, 0x20, 0x30],
    };
    let mut read_header = Smb2Header::request(Command::Read, 0);
    read_header.session_id = 0x1122;
    read_header.tree_id = 0x3344;

    let write_response = WriteResponse { count: 3 };
    let mut write_header = Smb2Header::request(Command::Write, 1);
    write_header.session_id = 0x1122;
    write_header.tree_id = 0x3344;

    let close_response = CloseResponse;
    let mut close_header = Smb2Header::request(Command::Close, 2);
    close_header.session_id = 0x1122;
    close_header.tree_id = 0x3344;

    let stream = MemoryStream::new(vec![
        NetBiosFrame::encode(
            &Smb2Packet {
                header: read_header,
                body: read_response.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: write_header,
                body: write_response.encode(),
            }
            .encode(),
        ),
        NetBiosFrame::encode(
            &Smb2Packet {
                header: close_header,
                body: close_response.encode(),
            }
            .encode(),
        ),
    ]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);

    assert_eq!(
        transport.read_pipe(0x3344, file_id(), 4096).unwrap(),
        vec![0x10, 0x20, 0x30]
    );
    transport.write_pipe(0x3344, file_id(), &[1, 2, 3]).unwrap();
    transport.close_pipe(0x3344, file_id()).unwrap();

    assert_eq!(transport.stream().writes.len(), 3);
    let read_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let read_packet = Smb2Packet::decode(&transport.stream().writes[0][4..4 + read_len]).unwrap();
    assert_eq!(read_packet.header.command, Command::Read);
    assert_eq!(read_packet.header.tree_id, 0x3344);

    let write_len = NetBiosFrame::payload_length(&transport.stream().writes[1][..4]).unwrap();
    let write_packet = Smb2Packet::decode(&transport.stream().writes[1][4..4 + write_len]).unwrap();
    assert_eq!(write_packet.header.command, Command::Write);
    assert_eq!(
        WriteRequest::decode(&write_packet.body).unwrap().data,
        vec![1, 2, 3]
    );

    let close_len = NetBiosFrame::payload_length(&transport.stream().writes[2][..4]).unwrap();
    let close_packet = Smb2Packet::decode(&transport.stream().writes[2][4..4 + close_len]).unwrap();
    assert_eq!(close_packet.header.command, Command::Close);
}

#[test]
fn pipe_transceive_uses_ioctl_and_returns_output_data() {
    let ioctl_response = IoctlResponse {
        output: vec![0x10, 0x20],
    };
    let mut ioctl_header = Smb2Header::request(Command::Ioctl, 0);
    ioctl_header.session_id = 0x1122;
    ioctl_header.tree_id = 0x3344;
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(
        &Smb2Packet {
            header: ioctl_header,
            body: ioctl_response.encode(),
        }
        .encode(),
    )]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);

    assert_eq!(
        transport
            .transceive_pipe(0x3344, file_id(), &[1, 2, 3], 4280)
            .unwrap(),
        vec![0x10, 0x20]
    );

    let ioctl_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let ioctl_packet = Smb2Packet::decode(&transport.stream().writes[0][4..4 + ioctl_len]).unwrap();
    assert_eq!(ioctl_packet.header.command, Command::Ioctl);
    assert_eq!(ioctl_packet.header.tree_id, 0x3344);
    assert_eq!(
        IoctlRequest::decode(&ioctl_packet.body).unwrap().input,
        vec![1, 2, 3]
    );
}

#[test]
fn pipe_read_accepts_buffer_overflow_status_with_data() {
    let read_response = ReadResponse {
        data: vec![0x10, 0x20],
    };
    let mut read_header = Smb2Header::request(Command::Read, 0);
    read_header.status = NtStatus::BUFFER_OVERFLOW;
    read_header.session_id = 0x1122;
    read_header.tree_id = 0x3344;
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(
        &Smb2Packet {
            header: read_header,
            body: read_response.encode(),
        }
        .encode(),
    )]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);

    assert_eq!(
        transport.read_pipe(0x3344, file_id(), 16).unwrap(),
        vec![0x10, 0x20]
    );
}

fn negotiate_response_body(max_transact: u32, max_read: u32, max_write: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&65u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&(Dialect::Smb302 as u16).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&[0x11; 16]);
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&max_transact.to_le_bytes());
    body.extend_from_slice(&max_read.to_le_bytes());
    body.extend_from_slice(&max_write.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&64u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body
}

#[test]
fn pipe_write_rejects_payload_larger_than_negotiated_limit() {
    let response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: negotiate_response_body(0x1000, 0x1000, 3),
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);
    transport.negotiate(&[Dialect::Smb302]).unwrap();

    let err = transport
        .write_pipe(0x3344, file_id(), &[1, 2, 3, 4])
        .unwrap_err();

    assert_eq!(
        err,
        msrpce_smb::Error::InvalidPacket("SMB2 write exceeds negotiated max write size")
    );
}

#[test]
fn pipe_transceive_rejects_payload_larger_than_negotiated_limit() {
    let response = Smb2Packet {
        header: Smb2Header::request(Command::Negotiate, 0),
        body: negotiate_response_body(3, 0x1000, 0x1000),
    };
    let stream = MemoryStream::new(vec![NetBiosFrame::encode(&response.encode())]);
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);
    transport.negotiate(&[Dialect::Smb302]).unwrap();

    let err = transport
        .transceive_pipe(0x3344, file_id(), &[1, 2, 3, 4], 4)
        .unwrap_err();

    assert_eq!(
        err,
        msrpce_smb::Error::InvalidPacket("SMB2 IOCTL input exceeds negotiated max transact size")
    );
}

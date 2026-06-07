use std::collections::VecDeque;
use std::io::{Read, Write};

use msrpce_dcerpc::{NcacnNpTransport, PduPacket, ResponsePdu, RpcTransport};
use msrpce_smb::{
    Command, FileId, IoctlRequest, IoctlResponse, NetBiosFrame, ReadResponse, Smb2Header,
    Smb2Packet, Smb2Transport, SmbNamedPipe,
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

fn read_frame(message_id: u64, tree_id: u32, data: &[u8]) -> Vec<u8> {
    let mut header = Smb2Header::request(Command::Read, message_id);
    header.session_id = 0x1122;
    header.tree_id = tree_id;
    NetBiosFrame::encode(
        &Smb2Packet {
            header,
            body: ReadResponse {
                data: data.to_vec(),
            }
            .encode(),
        }
        .encode(),
    )
}

fn ioctl_frame(message_id: u64, tree_id: u32, data: &[u8]) -> Vec<u8> {
    let mut header = Smb2Header::request(Command::Ioctl, message_id);
    header.session_id = 0x1122;
    header.tree_id = tree_id;
    NetBiosFrame::encode(
        &Smb2Packet {
            header,
            body: IoctlResponse {
                output: data.to_vec(),
            }
            .encode(),
        }
        .encode(),
    )
}

#[test]
fn ncacn_np_transport_reads_rpc_pdu_from_smb_named_pipe() {
    let rpc_bytes = PduPacket::from_response(
        7,
        ResponsePdu {
            alloc_hint: 3,
            ctx_id: 0,
            cancel_count: 0,
            stub_data: vec![1, 2, 3],
        },
    )
    .encode()
    .unwrap();
    let (rpc_header, rpc_body) = rpc_bytes.split_at(16);
    let stream = MemoryStream::new(vec![
        read_frame(0, 0x3344, rpc_header),
        read_frame(1, 0x3344, rpc_body),
    ]);
    let transport = Smb2Transport::new(stream).with_session_id(0x1122);
    let pipe = SmbNamedPipe::new(transport, 0x3344, file_id());
    let mut rpc_transport = NcacnNpTransport::new(pipe);

    assert_eq!(rpc_transport.recv_pdu().unwrap(), rpc_bytes);
}

#[test]
fn ncacn_np_transport_buffers_rpc_pdu_until_response_read() {
    let stream = MemoryStream::new(Vec::new());
    let transport = Smb2Transport::new(stream).with_session_id(0x1122);
    let pipe = SmbNamedPipe::new(transport, 0x3344, file_id());
    let mut rpc_transport = NcacnNpTransport::new(pipe);

    rpc_transport.send_pdu(&[5, 6, 7, 8]).unwrap();

    let pipe = rpc_transport.into_pipe();
    let transport = pipe.into_transport();
    assert!(transport.stream().writes.is_empty());
}

#[test]
fn ncacn_np_transport_transceives_rpc_request_response_over_smb_ioctl() {
    let rpc_response = PduPacket::from_response(
        7,
        ResponsePdu {
            alloc_hint: 3,
            ctx_id: 0,
            cancel_count: 0,
            stub_data: vec![1, 2, 3],
        },
    )
    .encode()
    .unwrap();
    let stream = MemoryStream::new(vec![ioctl_frame(0, 0x3344, &rpc_response)]);
    let transport = Smb2Transport::new(stream).with_session_id(0x1122);
    let pipe = SmbNamedPipe::new(transport, 0x3344, file_id());
    let mut rpc_transport = NcacnNpTransport::new(pipe);

    rpc_transport.send_pdu(&[5, 6, 7, 8]).unwrap();
    assert_eq!(rpc_transport.recv_pdu().unwrap(), rpc_response);

    let pipe = rpc_transport.into_pipe();
    let transport = pipe.into_transport();
    assert_eq!(transport.stream().writes.len(), 1);
    let len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let packet = Smb2Packet::decode(&transport.stream().writes[0][4..4 + len]).unwrap();
    assert_eq!(packet.header.command, Command::Ioctl);
    assert_eq!(
        IoctlRequest::decode(&packet.body).unwrap().input,
        vec![5, 6, 7, 8]
    );
}

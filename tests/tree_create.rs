use std::collections::VecDeque;
use std::io::{Read, Write};

use msrpce_smb::{
    Command, CreateDisposition, CreateOptions, CreateRequest, CreateResponse, FileAccessMask,
    FileAttributes, FileId, ImpersonationLevel, NetBiosFrame, ShareAccess, Smb2Header, Smb2Packet,
    Smb2Transport, TreeConnectRequest, TreeConnectResponse,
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

#[test]
fn tree_connect_request_encodes_utf16_unc_path() {
    let request = TreeConnectRequest::ipc("dc01.example.test");
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &9u16.to_le_bytes());
    assert_eq!(&bytes[4..6], &72u16.to_le_bytes());
    assert_eq!(&bytes[6..8], &48u16.to_le_bytes());
    assert_eq!(&bytes[8..12], &[b'\\', 0, b'\\', 0]);
}

#[test]
fn create_request_encodes_named_pipe_path() {
    let request = CreateRequest::named_pipe("lsarpc");
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &57u16.to_le_bytes());
    assert_eq!(bytes[2], 0);
    assert_eq!(bytes[3], ImpersonationLevel::Impersonation as u8);
    assert_eq!(
        &bytes[24..28],
        &(FileAccessMask::GENERIC_READ | FileAccessMask::GENERIC_WRITE).to_le_bytes()
    );
    assert_eq!(&bytes[28..32], &(FileAttributes::NORMAL).to_le_bytes());
    assert_eq!(
        &bytes[32..36],
        &(ShareAccess::READ | ShareAccess::WRITE).to_le_bytes()
    );
    assert_eq!(&bytes[36..40], &(CreateDisposition::OPEN).to_le_bytes());
    assert_eq!(
        &bytes[40..44],
        &(CreateOptions::NON_DIRECTORY_FILE).to_le_bytes()
    );
    assert_eq!(&bytes[44..46], &120u16.to_le_bytes());
    assert_eq!(&bytes[46..48], &12u16.to_le_bytes());
    assert_eq!(
        &bytes[56..68],
        &[b'l', 0, b's', 0, b'a', 0, b'r', 0, b'p', 0, b'c', 0]
    );
}

#[test]
fn tree_connect_and_create_named_pipe_use_session_and_tree_ids() {
    let tree_response = TreeConnectResponse {
        share_type: 1,
        share_flags: 0,
        capabilities: 0,
        maximal_access: 0x001F_01FF,
    };
    let mut tree_header = Smb2Header::request(Command::TreeConnect, 0);
    tree_header.session_id = 0x1122;
    tree_header.tree_id = 0x3344;

    let create_response = CreateResponse {
        file_id: FileId {
            persistent: 0xAA,
            volatile: 0xBB,
        },
    };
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
    let mut transport = Smb2Transport::new(stream).with_session_id(0x1122);

    let tree_id = transport.tree_connect_ipc("dc01.example.test").unwrap();
    let file_id = transport.create_named_pipe(tree_id, "lsarpc").unwrap();

    assert_eq!(tree_id, 0x3344);
    assert_eq!(file_id, create_response.file_id);
    assert_eq!(transport.stream().writes.len(), 2);

    let tree_len = NetBiosFrame::payload_length(&transport.stream().writes[0][..4]).unwrap();
    let tree_packet = Smb2Packet::decode(&transport.stream().writes[0][4..4 + tree_len]).unwrap();
    assert_eq!(tree_packet.header.session_id, 0x1122);
    assert_eq!(tree_packet.header.command, Command::TreeConnect);

    let create_len = NetBiosFrame::payload_length(&transport.stream().writes[1][..4]).unwrap();
    let create_packet =
        Smb2Packet::decode(&transport.stream().writes[1][4..4 + create_len]).unwrap();
    assert_eq!(create_packet.header.session_id, 0x1122);
    assert_eq!(create_packet.header.tree_id, 0x3344);
    assert_eq!(create_packet.header.command, Command::Create);
}

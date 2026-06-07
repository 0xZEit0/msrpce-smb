use msrpce_smb::{
    Command, Dialect, Error, NegotiateContext, NegotiateContextType, NegotiateRequest,
    NegotiateResponse, NetBiosFrame, NtStatus, Smb2Header,
};

#[test]
fn smb2_header_encodes_sync_request_wire_format() {
    let header = Smb2Header::request(Command::Negotiate, 42);
    let bytes = header.encode();

    assert_eq!(bytes.len(), 64);
    assert_eq!(&bytes[0..4], b"\xFESMB");
    assert_eq!(&bytes[4..6], &64u16.to_le_bytes());
    assert_eq!(&bytes[6..8], &1u16.to_le_bytes());
    assert_eq!(&bytes[8..12], &NtStatus::SUCCESS.0.to_le_bytes());
    assert_eq!(&bytes[12..14], &(Command::Negotiate as u16).to_le_bytes());
    assert_eq!(&bytes[14..16], &1u16.to_le_bytes());
    assert_eq!(&bytes[24..32], &42u64.to_le_bytes());
    assert_eq!(&bytes[32..36], &0u32.to_le_bytes());
    assert_eq!(&bytes[36..40], &0u32.to_le_bytes());
    assert_eq!(&bytes[40..48], &0u64.to_le_bytes());
    assert_eq!(&bytes[48..64], &[0u8; 16]);

    assert_eq!(Smb2Header::decode(&bytes).unwrap(), header);
}

#[test]
fn smb2_header_rejects_short_or_non_smb2_data() {
    assert_eq!(
        Smb2Header::decode(&[0; 8]).unwrap_err(),
        Error::InvalidPacket("SMB2 header requires 64 bytes")
    );

    let mut bytes = Smb2Header::request(Command::Negotiate, 1).encode();
    bytes[0] = 0;
    assert_eq!(
        Smb2Header::decode(&bytes).unwrap_err(),
        Error::InvalidPacket("invalid SMB2 protocol id")
    );
}

#[test]
fn smb2_packet_rejects_malformed_headers_without_panicking() {
    let mut invalid_protocol = vec![0u8; 64];
    invalid_protocol[4..6].copy_from_slice(&64u16.to_le_bytes());

    assert_eq!(
        msrpce_smb::Smb2Packet::decode(&invalid_protocol).unwrap_err(),
        Error::InvalidPacket("invalid SMB2 protocol id")
    );

    let mut invalid_command = Smb2Header::request(Command::Negotiate, 1).encode();
    invalid_command[12..14].copy_from_slice(&0xFFFFu16.to_le_bytes());

    assert_eq!(
        msrpce_smb::Smb2Packet::decode(&invalid_command).unwrap_err(),
        Error::UnsupportedCommand(0xFFFF)
    );
}

#[test]
fn status_errors_display_common_ntstatus_names() {
    let err = Error::Status {
        command: Command::SessionSetup,
        status: NtStatus::LOGON_FAILURE,
    };

    assert_eq!(
        err.to_string(),
        "SMB command SessionSetup failed with status STATUS_LOGON_FAILURE (0xC000006D)"
    );
}

#[test]
fn status_errors_display_expanded_common_ntstatus_names() {
    let cases = [
        (NtStatus::SUCCESS, "STATUS_SUCCESS"),
        (NtStatus::PENDING, "STATUS_PENDING"),
        (
            NtStatus::MORE_PROCESSING_REQUIRED,
            "STATUS_MORE_PROCESSING_REQUIRED",
        ),
        (NtStatus::ACCESS_DENIED, "STATUS_ACCESS_DENIED"),
        (
            NtStatus::OBJECT_NAME_NOT_FOUND,
            "STATUS_OBJECT_NAME_NOT_FOUND",
        ),
        (NtStatus::INVALID_PARAMETER, "STATUS_INVALID_PARAMETER"),
        (NtStatus::INVALID_HANDLE, "STATUS_INVALID_HANDLE"),
        (NtStatus::PIPE_BROKEN, "STATUS_PIPE_BROKEN"),
        (NtStatus::BUFFER_OVERFLOW, "STATUS_BUFFER_OVERFLOW"),
        (NtStatus::NOT_SUPPORTED, "STATUS_NOT_SUPPORTED"),
        (
            NtStatus::NETWORK_ACCESS_DENIED,
            "STATUS_NETWORK_ACCESS_DENIED",
        ),
    ];

    for (status, name) in cases {
        let err = Error::Status {
            command: Command::Ioctl,
            status,
        };
        assert_eq!(
            err.to_string(),
            format!(
                "SMB command Ioctl failed with status {name} (0x{:08X})",
                status.0
            )
        );
    }
}

#[test]
fn debug_helpers_preview_bytes_without_dumping_redacted_content() {
    assert_eq!(msrpce_smb::debug::hex_preview(&[0x10, 0x20], 8), "10 20");
    assert_eq!(
        msrpce_smb::debug::hex_preview(&[0x10, 0x20, 0x30, 0x40], 3),
        "10 20 30 ... (+1 bytes)"
    );
    let redacted = msrpce_smb::debug::redacted_bytes("security_buffer", &[0x4E, 0x54, 0x4C, 0x4D]);
    assert_eq!(redacted, "security_buffer=<redacted: 4 bytes>");
    assert!(!redacted.contains("4E"));
    assert!(!redacted.contains("NTLM"));
}

#[test]
fn direct_tcp_frame_prefixes_payload_with_24_bit_big_endian_length() {
    let frame = NetBiosFrame::encode(b"\xFE\x53\x4D\x42");

    assert_eq!(frame, vec![0x00, 0x00, 0x00, 0x04, 0xFE, 0x53, 0x4D, 0x42]);
    assert_eq!(NetBiosFrame::payload_length(&frame[..4]).unwrap(), 4);
}

#[test]
fn negotiate_request_encodes_smb2_dialects() {
    let request = NegotiateRequest::new(vec![Dialect::Smb202, Dialect::Smb210]);
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &36u16.to_le_bytes());
    assert_eq!(&bytes[2..4], &2u16.to_le_bytes());
    assert_eq!(&bytes[4..6], &1u16.to_le_bytes());
    assert_eq!(&bytes[8..12], &0u32.to_le_bytes());
    assert_eq!(&bytes[12..28], &[0u8; 16]);
    assert_eq!(&bytes[28..36], &[0u8; 8]);
    assert_eq!(&bytes[36..38], &(Dialect::Smb202 as u16).to_le_bytes());
    assert_eq!(&bytes[38..40], &(Dialect::Smb210 as u16).to_le_bytes());
}

#[test]
fn negotiate_request_encodes_smb311_preauth_and_signing_contexts() {
    let request = NegotiateRequest::new(vec![Dialect::Smb302, Dialect::Smb311]);
    let bytes = request.encode();

    assert_eq!(&bytes[0..2], &36u16.to_le_bytes());
    assert_eq!(&bytes[2..4], &2u16.to_le_bytes());
    let context_offset = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
    let context_count = u16::from_le_bytes(bytes[32..34].try_into().unwrap());

    assert_eq!(context_count, 2);
    assert!(context_offset.is_multiple_of(8));

    let contexts =
        NegotiateContext::decode_list(&bytes, context_offset - Smb2Header::LEN, context_count)
            .unwrap();
    assert_eq!(
        contexts[0].context_type,
        NegotiateContextType::PreauthIntegrityCapabilities
    );
    assert_eq!(contexts[0].data[0..2], 1u16.to_le_bytes());
    assert_eq!(contexts[0].data[4..6], 1u16.to_le_bytes());
    assert_eq!(
        contexts[1].context_type,
        NegotiateContextType::SigningCapabilities
    );
    assert_eq!(contexts[1].data, vec![1, 0, 1, 0]);
}

#[test]
fn negotiate_packet_combines_header_and_body() {
    let packet = NegotiateRequest::new(vec![Dialect::Smb202]).packet(7);

    assert_eq!(packet.header.command, Command::Negotiate);
    assert_eq!(packet.header.message_id, 7);
    assert_eq!(&packet.body[..2], &36u16.to_le_bytes());
    assert_eq!(packet.encode().len(), 64 + packet.body.len());
}

#[test]
fn negotiate_response_decodes_selected_dialect_and_security_buffer() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&65u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&(Dialect::Smb210 as u16).to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&[0x11; 16]);
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&128u16.to_le_bytes());
    bytes.extend_from_slice(&3u16.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

    let response = NegotiateResponse::decode(&bytes).unwrap();

    assert_eq!(response.security_mode, 1);
    assert_eq!(response.dialect, Dialect::Smb210);
    assert_eq!(response.server_guid, [0x11; 16]);
    assert_eq!(response.max_read_size, 0x0001_0000);
    assert_eq!(response.security_buffer, vec![0xAA, 0xBB, 0xCC]);
}

#[test]
fn negotiate_response_decodes_smb311_contexts() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&65u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&(Dialect::Smb311 as u16).to_le_bytes());
    bytes.extend_from_slice(&3u16.to_le_bytes());
    bytes.extend_from_slice(&[0x11; 16]);
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&128u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&128u32.to_le_bytes());
    bytes.resize(64, 0);
    bytes.extend_from_slice(&NegotiateContext::preauth_sha512(Vec::new()).encode());
    bytes.extend_from_slice(&NegotiateContext::signing_aes_cmac().encode());
    bytes.extend_from_slice(&NegotiateContext::encryption_aes128_ccm().encode());

    let response = NegotiateResponse::decode(&bytes).unwrap();

    assert_eq!(response.dialect, Dialect::Smb311);
    assert!(response.supports_preauth_sha512());
    assert!(response.supports_aes_cmac_signing());
    assert!(response.supports_encryption());
}

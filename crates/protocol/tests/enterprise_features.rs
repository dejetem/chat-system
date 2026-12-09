use protocol::{
    AdminActionPayload, AdminCommand, Codec, FetchHistoryPayload, Frame, HEADER_SIZE,
    MediaOperation, MediaRequestPayload, MediaResponsePayload, Message, MessageType, ProtocolError,
    ReadReceiptPayload,
};

#[test]
fn media_read_receipt_history_and_gdpr_commands_round_trip() {
    let cases = vec![
        Message::MediaRequest(MediaRequestPayload {
            operation: MediaOperation::Upload,
            key: "attachments/room-10/blob.bin".to_string(),
        }),
        Message::MediaResponse(MediaResponsePayload {
            operation: MediaOperation::Download,
            key: "attachments/room-10/blob.bin".to_string(),
            url: "https://s3.example.com/chat-media/attachments/room-10/blob.bin?sig=abc"
                .to_string(),
            expires_in_secs: 900,
        }),
        Message::ReadReceipt(ReadReceiptPayload {
            message_id: 42,
            room_id: Some(7),
            reader: "bob".to_string(),
        }),
        Message::ReadReceipt(ReadReceiptPayload {
            message_id: 99,
            room_id: None,
            reader: "alice".to_string(),
        }),
        Message::FetchHistory(FetchHistoryPayload {
            room_id: 7,
            before_message_id: Some(50),
            limit: 25,
        }),
        Message::FetchHistory(FetchHistoryPayload {
            room_id: 7,
            before_message_id: None,
            limit: 10,
        }),
        Message::AdminAction(AdminActionPayload {
            command: AdminCommand::DeleteUserData {
                target_username: "charlie".to_string(),
            },
        }),
        Message::AdminAction(AdminActionPayload {
            command: AdminCommand::PurgeExpiredMessages {
                older_than_secs: 86_400,
            },
        }),
    ];

    for msg in cases {
        let frame = Frame::new(msg);
        let bytes = Codec::encode(&frame).unwrap();
        let decoded = Codec::decode(&bytes).unwrap();
        assert_eq!(decoded, frame);
    }
}

#[test]
fn invalid_media_operation_tag_is_rejected() {
    let frame = Frame::new(Message::MediaRequest(MediaRequestPayload {
        operation: MediaOperation::Upload,
        key: "attachments/test.bin".to_string(),
    }));
    let mut bytes = Codec::encode(&frame).unwrap();
    assert_eq!(bytes[3], MessageType::MediaRequest as u8);
    bytes[HEADER_SIZE] = 99;
    assert!(matches!(
        Codec::decode(&bytes),
        Err(ProtocolError::InvalidPayload)
    ));
}

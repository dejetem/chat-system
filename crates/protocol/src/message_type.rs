// This identifies packet types.

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Ping = 1,
    Pong = 2,

    Auth = 3,
    AuthOk = 4,
    AuthFailed = 5,

    JoinRoom = 6,
    LeaveRoom = 7,

    RoomMessage = 8,
    PrivateMessage = 9,

    Ack = 10,

    Error = 11,

    PresenceUpdate = 12,
    PresenceQuery = 13,
    PresenceSubscribe = 14,
    TypingIndicator = 15,
    AdminAction = 16,
    MediaRequest = 17,
    MediaResponse = 18,
    ReadReceipt = 19,
    FetchHistory = 20,
}

impl TryFrom<u8> for MessageType {
    type Error = crate::error::ProtocolError;

    fn try_from(value: u8) -> Result<Self, crate::error::ProtocolError> {
        match value {
            1 => Ok(MessageType::Ping),
            2 => Ok(MessageType::Pong),
            3 => Ok(MessageType::Auth),
            4 => Ok(MessageType::AuthOk),
            5 => Ok(MessageType::AuthFailed),
            6 => Ok(MessageType::JoinRoom),
            7 => Ok(MessageType::LeaveRoom),
            8 => Ok(MessageType::RoomMessage),
            9 => Ok(MessageType::PrivateMessage),
            10 => Ok(MessageType::Ack),
            11 => Ok(MessageType::Error),
            12 => Ok(MessageType::PresenceUpdate),
            13 => Ok(MessageType::PresenceQuery),
            14 => Ok(MessageType::PresenceSubscribe),
            15 => Ok(MessageType::TypingIndicator),
            16 => Ok(MessageType::AdminAction),
            17 => Ok(MessageType::MediaRequest),
            18 => Ok(MessageType::MediaResponse),
            19 => Ok(MessageType::ReadReceipt),
            20 => Ok(MessageType::FetchHistory),
            _ => Err(crate::error::ProtocolError::UnknownMessage),
        }
    }
}

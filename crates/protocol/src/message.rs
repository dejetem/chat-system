// This becomes the central protocol abstraction.
use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::payloads::*;
use crate::{MessageType, ProtocolError};

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Ping(PingPayload),

    Pong(PongPayload),

    Auth(AuthPayload),

    AuthOk(AuthOkPayload),

    AuthFailed(AuthFailedPayload),

    JoinRoom(JoinRoomPayload),

    LeaveRoom(LeaveRoomPayload),

    RoomMessage(RoomMessagePayload),

    PrivateMessage(PrivateMessagePayload),

    Ack(AckPayload),

    Error(ErrorPayload),

    PresenceUpdate(PresenceUpdatePayload),

    PresenceQuery(PresenceQueryPayload),

    PresenceSubscribe(PresenceSubscribePayload),

    TypingIndicator(TypingIndicatorPayload),

    AdminAction(AdminActionPayload),

    MediaRequest(MediaRequestPayload),

    MediaResponse(MediaResponsePayload),

    ReadReceipt(ReadReceiptPayload),

    FetchHistory(FetchHistoryPayload),
}

fn check_string_len(value: &str) -> Result<(), ProtocolError> {
    if value.len() > crate::constants::MAX_STRING_LEN {
        return Err(ProtocolError::FrameTooLarge);
    }
    Ok(())
}

impl Message {
    /// Verifies that every variable-length string field fits within `MAX_STRING_LEN` (`u16::MAX`) bytes.
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        match self {
            Message::Ping(_)
            | Message::Pong(_)
            | Message::AuthOk(_)
            | Message::AuthFailed(_)
            | Message::JoinRoom(_)
            | Message::LeaveRoom(_)
            | Message::Ack(_) => Ok(()),
            Message::Auth(payload) => {
                check_string_len(&payload.username)?;
                check_string_len(&payload.token)
            }
            Message::RoomMessage(payload) => {
                check_string_len(&payload.message)?;
                if let Some(cid) = &payload.client_msg_id {
                    check_string_len(cid)?;
                }
                Ok(())
            }
            Message::PrivateMessage(payload) => {
                check_string_len(&payload.recipient)?;
                check_string_len(&payload.message)?;
                if let Some(cid) = &payload.client_msg_id {
                    check_string_len(cid)?;
                }
                Ok(())
            }
            Message::Error(payload) => check_string_len(&payload.message),
            Message::PresenceUpdate(payload) => {
                check_string_len(&payload.username)?;
                check_string_len(&payload.node_id)
            }
            Message::PresenceQuery(payload) => check_string_len(&payload.username),
            Message::PresenceSubscribe(payload) => check_string_len(&payload.username),
            Message::TypingIndicator(payload) => {
                check_string_len(&payload.username)?;
                if let TypingTarget::Direct(recipient) = &payload.target {
                    check_string_len(recipient)?;
                }
                Ok(())
            }
            Message::AdminAction(payload) => match &payload.command {
                AdminCommand::KickFromRoom {
                    target_username, ..
                } => check_string_len(target_username),
                AdminCommand::SetUserRole {
                    target_username,
                    role,
                } => {
                    check_string_len(target_username)?;
                    check_string_len(role)
                }
                AdminCommand::BanUser {
                    target_username,
                    reason,
                } => {
                    check_string_len(target_username)?;
                    check_string_len(reason)
                }
                AdminCommand::UnbanUser { target_username } => check_string_len(target_username),
                AdminCommand::DeleteUserData { target_username } => {
                    check_string_len(target_username)
                }
                AdminCommand::PurgeExpiredMessages { .. } => Ok(()),
            },
            Message::MediaRequest(payload) => check_string_len(&payload.key),
            Message::MediaResponse(payload) => {
                check_string_len(&payload.key)?;
                check_string_len(&payload.url)
            }
            Message::ReadReceipt(payload) => check_string_len(&payload.reader),
            Message::FetchHistory(_) => Ok(()),
        }
    }

    pub fn message_type(&self) -> MessageType {
        match self {
            Message::Ping(_) => PingPayload::TYPE,

            Message::Pong(_) => PongPayload::TYPE,

            Message::Auth(_) => AuthPayload::TYPE,

            Message::AuthOk(_) => AuthOkPayload::TYPE,

            Message::AuthFailed(_) => AuthFailedPayload::TYPE,

            Message::JoinRoom(_) => JoinRoomPayload::TYPE,

            Message::LeaveRoom(_) => LeaveRoomPayload::TYPE,

            Message::RoomMessage(_) => RoomMessagePayload::TYPE,

            Message::PrivateMessage(_) => PrivateMessagePayload::TYPE,

            Message::Ack(_) => AckPayload::TYPE,

            Message::Error(_) => ErrorPayload::TYPE,

            Message::PresenceUpdate(_) => PresenceUpdatePayload::TYPE,

            Message::PresenceQuery(_) => PresenceQueryPayload::TYPE,

            Message::PresenceSubscribe(_) => PresenceSubscribePayload::TYPE,

            Message::TypingIndicator(_) => TypingIndicatorPayload::TYPE,

            Message::AdminAction(_) => AdminActionPayload::TYPE,

            Message::MediaRequest(_) => MediaRequestPayload::TYPE,

            Message::MediaResponse(_) => MediaResponsePayload::TYPE,

            Message::ReadReceipt(_) => ReadReceiptPayload::TYPE,

            Message::FetchHistory(_) => FetchHistoryPayload::TYPE,
        }
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) {
        match self {
            Message::Ping(payload) => payload.encode(buffer),

            Message::Pong(payload) => payload.encode(buffer),

            Message::Auth(payload) => payload.encode(buffer),

            Message::AuthOk(payload) => payload.encode(buffer),

            Message::AuthFailed(payload) => payload.encode(buffer),

            Message::JoinRoom(payload) => payload.encode(buffer),

            Message::LeaveRoom(payload) => payload.encode(buffer),

            Message::RoomMessage(payload) => payload.encode(buffer),

            Message::PrivateMessage(payload) => payload.encode(buffer),

            Message::Ack(payload) => payload.encode(buffer),

            Message::Error(payload) => payload.encode(buffer),

            Message::PresenceUpdate(payload) => payload.encode(buffer),

            Message::PresenceQuery(payload) => payload.encode(buffer),

            Message::PresenceSubscribe(payload) => payload.encode(buffer),

            Message::TypingIndicator(payload) => payload.encode(buffer),

            Message::AdminAction(payload) => payload.encode(buffer),

            Message::MediaRequest(payload) => payload.encode(buffer),

            Message::MediaResponse(payload) => payload.encode(buffer),

            Message::ReadReceipt(payload) => payload.encode(buffer),

            Message::FetchHistory(payload) => payload.encode(buffer),
        }
    }

    pub fn decode(message_type: MessageType, cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        match message_type {
            MessageType::Ping => Ok(Message::Ping(PingPayload::decode(cursor)?)),

            MessageType::Pong => Ok(Message::Pong(PongPayload::decode(cursor)?)),

            MessageType::Auth => Ok(Message::Auth(AuthPayload::decode(cursor)?)),

            MessageType::AuthOk => Ok(Message::AuthOk(AuthOkPayload::decode(cursor)?)),

            MessageType::AuthFailed => Ok(Message::AuthFailed(AuthFailedPayload::decode(cursor)?)),

            MessageType::JoinRoom => Ok(Message::JoinRoom(JoinRoomPayload::decode(cursor)?)),

            MessageType::LeaveRoom => Ok(Message::LeaveRoom(LeaveRoomPayload::decode(cursor)?)),

            MessageType::RoomMessage => {
                Ok(Message::RoomMessage(RoomMessagePayload::decode(cursor)?))
            }

            MessageType::PrivateMessage => Ok(Message::PrivateMessage(
                PrivateMessagePayload::decode(cursor)?,
            )),
            MessageType::Ack => Ok(Message::Ack(AckPayload::decode(cursor)?)),

            MessageType::Error => Ok(Message::Error(ErrorPayload::decode(cursor)?)),

            MessageType::PresenceUpdate => Ok(Message::PresenceUpdate(
                PresenceUpdatePayload::decode(cursor)?,
            )),

            MessageType::PresenceQuery => Ok(Message::PresenceQuery(PresenceQueryPayload::decode(
                cursor,
            )?)),

            MessageType::PresenceSubscribe => Ok(Message::PresenceSubscribe(
                PresenceSubscribePayload::decode(cursor)?,
            )),

            MessageType::TypingIndicator => Ok(Message::TypingIndicator(
                TypingIndicatorPayload::decode(cursor)?,
            )),

            MessageType::AdminAction => {
                Ok(Message::AdminAction(AdminActionPayload::decode(cursor)?))
            }

            MessageType::MediaRequest => {
                Ok(Message::MediaRequest(MediaRequestPayload::decode(cursor)?))
            }

            MessageType::MediaResponse => Ok(Message::MediaResponse(MediaResponsePayload::decode(
                cursor,
            )?)),

            MessageType::ReadReceipt => {
                Ok(Message::ReadReceipt(ReadReceiptPayload::decode(cursor)?))
            }

            MessageType::FetchHistory => {
                Ok(Message::FetchHistory(FetchHistoryPayload::decode(cursor)?))
            }
        }
    }
}

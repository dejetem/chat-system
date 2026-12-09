use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

const TAG_KICK_FROM_ROOM: u8 = 0;
const TAG_SET_USER_ROLE: u8 = 1;
const TAG_BAN_USER: u8 = 2;
const TAG_UNBAN_USER: u8 = 3;
const TAG_DELETE_USER_DATA: u8 = 4;
const TAG_PURGE_EXPIRED_MESSAGES: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCommand {
    KickFromRoom {
        room_id: u64,
        target_username: String,
    },
    SetUserRole {
        target_username: String,
        role: String,
    },
    BanUser {
        target_username: String,
        reason: String,
    },
    UnbanUser {
        target_username: String,
    },
    DeleteUserData {
        target_username: String,
    },
    PurgeExpiredMessages {
        older_than_secs: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminActionPayload {
    pub command: AdminCommand,
}

impl BinarySerializable for AdminActionPayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        match &self.command {
            AdminCommand::KickFromRoom {
                room_id,
                target_username,
            } => {
                crate::io::write_u8(buffer, TAG_KICK_FROM_ROOM);
                crate::io::write_u64(buffer, *room_id);
                crate::io::write_string(buffer, target_username);
            }
            AdminCommand::SetUserRole {
                target_username,
                role,
            } => {
                crate::io::write_u8(buffer, TAG_SET_USER_ROLE);
                crate::io::write_string(buffer, target_username);
                crate::io::write_string(buffer, role);
            }
            AdminCommand::BanUser {
                target_username,
                reason,
            } => {
                crate::io::write_u8(buffer, TAG_BAN_USER);
                crate::io::write_string(buffer, target_username);
                crate::io::write_string(buffer, reason);
            }
            AdminCommand::UnbanUser { target_username } => {
                crate::io::write_u8(buffer, TAG_UNBAN_USER);
                crate::io::write_string(buffer, target_username);
            }
            AdminCommand::DeleteUserData { target_username } => {
                crate::io::write_u8(buffer, TAG_DELETE_USER_DATA);
                crate::io::write_string(buffer, target_username);
            }
            AdminCommand::PurgeExpiredMessages { older_than_secs } => {
                crate::io::write_u8(buffer, TAG_PURGE_EXPIRED_MESSAGES);
                crate::io::write_u64(buffer, *older_than_secs);
            }
        }
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let command = match crate::io::read_u8(cursor)? {
            TAG_KICK_FROM_ROOM => AdminCommand::KickFromRoom {
                room_id: crate::io::read_u64(cursor)?,
                target_username: crate::io::read_string(cursor)?,
            },
            TAG_SET_USER_ROLE => AdminCommand::SetUserRole {
                target_username: crate::io::read_string(cursor)?,
                role: crate::io::read_string(cursor)?,
            },
            TAG_BAN_USER => AdminCommand::BanUser {
                target_username: crate::io::read_string(cursor)?,
                reason: crate::io::read_string(cursor)?,
            },
            TAG_UNBAN_USER => AdminCommand::UnbanUser {
                target_username: crate::io::read_string(cursor)?,
            },
            TAG_DELETE_USER_DATA => AdminCommand::DeleteUserData {
                target_username: crate::io::read_string(cursor)?,
            },
            TAG_PURGE_EXPIRED_MESSAGES => AdminCommand::PurgeExpiredMessages {
                older_than_secs: crate::io::read_u64(cursor)?,
            },
            _ => return Err(ProtocolError::InvalidPayload),
        };
        Ok(Self { command })
    }
}

impl ProtocolMessage for AdminActionPayload {
    const TYPE: MessageType = MessageType::AdminAction;
}

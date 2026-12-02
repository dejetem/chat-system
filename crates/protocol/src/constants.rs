// Stores protocol constants.
pub const MAGIC: u16 = 0xCAFE;

pub const HEADER_SIZE: usize = 8;

pub const PROTOCOL_VERSION: u8 = 1;

pub const MAX_FRAME_SIZE: usize = 1024 * 1024;

pub const MAX_STRING_LEN: usize = u16::MAX as usize;

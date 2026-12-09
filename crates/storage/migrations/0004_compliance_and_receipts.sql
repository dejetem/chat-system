-- Phase 15+ Compliance & Read Receipts
-- Adds durable message read receipts and a retention index on messages(created_at).

CREATE TABLE IF NOT EXISTS message_read_receipts (
    message_id BIGINT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    reader_id  BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    read_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (message_id, reader_id)
);

CREATE INDEX IF NOT EXISTS idx_message_read_receipts_reader
    ON message_read_receipts (reader_id, read_at DESC);

CREATE INDEX IF NOT EXISTS idx_messages_created_at
    ON messages (created_at);


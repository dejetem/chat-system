-- Phase 10: Reliability — idempotent client_msg_id deduplication and durable delivery acknowledgements.
-- Invariants unchanged: opaque ciphertext only in `messages.body`, no server-side text search indexes.

ALTER TABLE messages
    ADD COLUMN IF NOT EXISTS client_msg_id TEXT
    CHECK (client_msg_id IS NULL OR char_length(btrim(client_msg_id)) BETWEEN 1 AND 128);

CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_sender_client_msg_id
    ON messages (sender_id, client_msg_id)
    WHERE client_msg_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS message_acks (
    recipient_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id BIGINT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    acked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (recipient_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_message_acks_message_id
    ON message_acks (message_id);


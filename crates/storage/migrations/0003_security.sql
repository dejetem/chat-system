-- Phase 11: Security — persistent user ban state and durable security audit logs.
-- Invariants unchanged: E2EE ciphertext only in messages.body; no plaintext message bodies in audit_logs.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS banned BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS ban_reason TEXT
    CHECK (ban_reason IS NULL OR char_length(btrim(ban_reason)) BETWEEN 1 AND 512);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL CHECK (char_length(btrim(event_type)) BETWEEN 1 AND 64),
    actor_username TEXT CHECK (actor_username IS NULL OR char_length(btrim(actor_username)) BETWEEN 1 AND 128),
    actor_role TEXT CHECK (actor_role IS NULL OR actor_role IN ('user', 'moderator', 'admin')),
    target_username TEXT CHECK (target_username IS NULL OR char_length(btrim(target_username)) BETWEEN 1 AND 128),
    room_id BIGINT CHECK (room_id IS NULL OR room_id >= 0),
    peer_addr TEXT CHECK (peer_addr IS NULL OR char_length(btrim(peer_addr)) BETWEEN 1 AND 128),
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    detail TEXT CHECK (detail IS NULL OR char_length(btrim(detail)) BETWEEN 1 AND 512),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created
    ON audit_logs (actor_username, created_at DESC)
    WHERE actor_username IS NOT NULL;


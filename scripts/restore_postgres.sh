#!/usr/bin/env bash
# Production PostgreSQL restore script with SHA-256 verification.
# Usage:
#   DATABASE_URL="postgres://..." CONFIRM_RESTORE=YES ./scripts/restore_postgres.sh <backup_file.dump>

set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must be set}"
BACKUP_FILE="${1:?Usage: $0 <backup_file.dump>}"
CHECKSUM_FILE="${BACKUP_FILE}.sha256"

if [[ ! -f "${BACKUP_FILE}" ]]; then
  echo "[restore] ERROR: backup file not found: ${BACKUP_FILE}" >&2
  exit 1
fi

if [[ "${CONFIRM_RESTORE:-}" != "YES" ]]; then
  echo "[restore] Refusing destructive restore without CONFIRM_RESTORE=YES" >&2
  exit 1
fi

if [[ -f "${CHECKSUM_FILE}" ]]; then
  echo "[restore] Verifying SHA-256 checksum..."
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${CHECKSUM_FILE}"
  else
    shasum -a 256 -c "${CHECKSUM_FILE}"
  fi
fi

echo "[restore] Restoring ${BACKUP_FILE} into target PostgreSQL database..."
pg_restore \
  --clean \
  --if-exists \
  --no-owner \
  --no-privileges \
  --single-transaction \
  --dbname="${DATABASE_URL}" \
  "${BACKUP_FILE}"

echo "[restore] Restore complete. Run 'chat-node --migrate-only' to verify schema state."


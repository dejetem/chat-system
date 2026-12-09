#!/usr/bin/env bash
# Production PostgreSQL logical backup script with SHA-256 verification and optional S3 upload.
# Usage:
#   DATABASE_URL="postgres://..." ./scripts/backup_postgres.sh [output_dir]
#   BACKUP_S3_URI="s3://my-backups/chat-system/" DATABASE_URL="postgres://..." ./scripts/backup_postgres.sh

set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must be set}"

OUTPUT_DIR="${1:-./backups}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="${OUTPUT_DIR}/chat-system-${TIMESTAMP}.dump"
CHECKSUM_FILE="${BACKUP_FILE}.sha256"

mkdir -p "${OUTPUT_DIR}"

echo "[backup] Dumping PostgreSQL database to ${BACKUP_FILE}..."
pg_dump \
  --format=custom \
  --compress=6 \
  --no-owner \
  --no-privileges \
  --dbname="${DATABASE_URL}" \
  --file="${BACKUP_FILE}"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${BACKUP_FILE}" > "${CHECKSUM_FILE}"
else
  shasum -a 256 "${BACKUP_FILE}" > "${CHECKSUM_FILE}"
fi

echo "[backup] Backup complete: $(ls -lh "${BACKUP_FILE}" | awk '{print $5}') (checksum: ${CHECKSUM_FILE})"

if [[ -n "${BACKUP_S3_URI:-}" ]]; then
  echo "[backup] Uploading backup and checksum to ${BACKUP_S3_URI}..."
  aws s3 cp "${BACKUP_FILE}" "${BACKUP_S3_URI}" --sse AES256
  aws s3 cp "${CHECKSUM_FILE}" "${BACKUP_S3_URI}" --sse AES256
  echo "[backup] S3 upload complete."
fi


#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SOURCE_DIR="${KENNET_WEB_DATA:-/var/lib/kennet-web-dashboard}"
BACKUP_DIR="${KENNET_WEB_BACKUP_DIR:-/var/backups/kennet-web-dashboard}"
install -d -o root -g root -m 0700 "${BACKUP_DIR}"

mapfile -t FILES < <(find "${SOURCE_DIR}" -maxdepth 1 -type f \
  \( -name 'metrics.jsonl' -o -name 'events.jsonl' -o -name 'account_last_seen.json' \) -print 2>/dev/null | sort)
if ((${#FILES[@]} == 0)); then
  echo "No dashboard history files exist yet; skipping archive."
  exit 0
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TEMP="${BACKUP_DIR}/.dashboard-${STAMP}.tar.gz.tmp"
TARGET="${BACKUP_DIR}/dashboard-${STAMP}.tar.gz"
RELATIVE_FILES=()
for file in "${FILES[@]}"; do RELATIVE_FILES+=("${file#"${SOURCE_DIR}"/}"); done
tar -czf "${TEMP}" -C "${SOURCE_DIR}" "${RELATIVE_FILES[@]}"
chmod 0600 "${TEMP}"
mv -f -- "${TEMP}" "${TARGET}"
find "${BACKUP_DIR}" -maxdepth 1 -type f -name 'dashboard-*.tar.gz' -mtime +30 -delete
find "${BACKUP_DIR}" -maxdepth 1 -type f -name '.dashboard-*.tmp' -mtime +30 -delete
echo "Dashboard history backup written: ${TARGET}"

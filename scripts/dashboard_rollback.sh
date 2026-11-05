#!/usr/bin/env bash
# Puts the dashboard back as it was when scripts/dashboard_backup.sh ran, rebuilds, and checks the result.
# Run it from the repository root.
#
#   ./scripts/dashboard_rollback.sh                 uses the backup path the last backup wrote down
#   ./scripts/dashboard_rollback.sh /some/folder    uses that backup

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
DASH_UNIT_CMD="${DASH_UNIT_CMD:-$RUN python -m app.dashboard_test}"
REBUILD_CMD="${REBUILD_CMD:-docker compose up -d --build}"

SRC="${1:-$(cat "$HOME/.dashboard-backup-path" 2>/dev/null)}"
[ -n "$SRC" ] && [ -d "$SRC" ] || { echo "No backup folder found. Give one: ./scripts/dashboard_rollback.sh <folder>"; exit 1; }
[ -f backend/app/dashboard.py ] || { echo "Run this from the repository root."; exit 1; }
(cd "$SRC" && sha256sum -c --quiet files.sha256) || { echo "The backup in $SRC does not match its checksums. Nothing was changed."; exit 1; }

echo "Restoring from $SRC (git commit then: $(cat "$SRC/git-head.txt"))"
while read -r sum file; do
  file="${file#\*}"
  cp -p "$SRC/$file" "$file" && echo "  restored $file"
done < "$SRC/files.sha256"
while read -r file; do
  [ -n "$file" ] && [ -f "$file" ] && rm -f "$file" && echo "  removed  $file (it did not exist when the backup was made)"
done < "$SRC/absent.txt"

echo "Rebuilding..."
$REBUILD_CMD > /dev/null 2>&1
for i in $(seq 1 40); do
  code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "$API/dashboard/api/overview")
  [ "$code" = "200" ] && break
  sleep 1
done
echo "API answers: $code"

now=$($DASH_UNIT_CMD 2>&1 | tail -1)
was=$(cat "$SRC/baseline.txt")
echo "dashboard tests at backup time: $was"
echo "dashboard tests now:            $now"
if [ "$code" = "200" ] && [ "$now" = "$was" ]; then echo "ROLLBACK OK: the dashboard is back as it was."; else echo "ROLLBACK CHECK FAILED: compare the two lines above (a rebuild may still be starting: run the tests again)."; exit 1; fi

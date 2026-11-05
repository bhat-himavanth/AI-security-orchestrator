#!/usr/bin/env bash
# Saves the dashboard files exactly as they are now, so scripts/dashboard_rollback.sh can put them back.
# Run it from the repository root BEFORE changing the dashboard. It changes nothing in the repository.
#
#   ./scripts/dashboard_backup.sh              saves to ~/dashboard-backup-<date and time>
#   ./scripts/dashboard_backup.sh /some/folder saves there instead

RUN="${RUN:-docker compose exec -T api}"
DASH_UNIT_CMD="${DASH_UNIT_CMD:-$RUN python -m app.dashboard_test}"
FILES="backend/app/dashboard.py backend/app/web/dashboard.html backend/app/dashboard_test.py backend/app/dashboard_browser_test.py scripts/validate_phase23.sh"
DEST="${1:-$HOME/dashboard-backup-$(date +%Y%m%d-%H%M%S)}"

[ -f backend/app/dashboard.py ] || { echo "Run this from the repository root (backend/app/dashboard.py not found)."; exit 1; }
[ -e "$DEST" ] && [ -n "$(ls -A "$DEST" 2>/dev/null)" ] && { echo "$DEST already holds files; pick another folder."; exit 1; }
mkdir -p "$DEST" || exit 1
: > "$DEST/absent.txt"
: > "$DEST/files.sha256"
for file in $FILES; do
  if [ -f "$file" ]; then
    mkdir -p "$DEST/$(dirname "$file")"
    cp -p "$file" "$DEST/$file"
    (cd "$DEST" && sha256sum "$file" >> files.sha256)
  else
    echo "$file" >> "$DEST/absent.txt"   # did not exist yet: the rollback removes it again
  fi
done
last=$($DASH_UNIT_CMD 2>&1 | tail -1)
echo "$last" > "$DEST/baseline.txt"
git rev-parse --short HEAD > "$DEST/git-head.txt" 2>/dev/null || echo "no git" > "$DEST/git-head.txt"
echo "$DEST" > "$HOME/.dashboard-backup-path"

echo "Saved to $DEST"
echo "  files saved:        $(wc -l < "$DEST/files.sha256")"
echo "  files not there yet: $(wc -l < "$DEST/absent.txt") (the rollback will remove them)"
echo "  dashboard tests now: ${last:-could not run (is the API container up?)}"
echo "  git commit:          $(cat "$DEST/git-head.txt")"
echo "Undo later with: ./scripts/dashboard_rollback.sh"

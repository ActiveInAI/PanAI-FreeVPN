#!/usr/bin/env bash
# Install from the private rendered tree after registering the fleet.
set -euo pipefail
umask 077
[[ $# == 1 && $EUID != 0 && "$1" = /* && -f "$1" && -O "$1" && ! -L "$1" && "$(stat -c %a "$1")" = 600 ]]
cd -- "$(dirname -- "$0")/.."
app="$HOME/.local/share/panai-fleet"
units="$HOME/.config/systemd/user"
keys="$HOME/.local/share/panai-fleet-recovery"
python="${PANAI_PYTHON:-$HOME/.venvs/ai/bin/python}"
test -x "$python"
test -x "$app/center"
test -s "$keys/recipient.gpg"
test -f .private-release.json
state="$HOME/.local/state/panai-fleet"
install -d -m700 "$state"
(
  cd control
  go mod verify
  CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$app/quality-go.next" ./cmd/quality
)
printf '%s\n' '{"iad":"192.0.2.232","lax":"192.0.2.231","akl":"192.0.2.233","domain":"vpn-origin.example"}' > "$state/quality-targets.json.next"
mv -T "$state/quality-targets.json.next" "$state/quality-targets.json"
mv -T "$app/quality-go.next" "$app/quality-go"
printf '#!/bin/bash\nexec %q %q\n' "$app/quality-go" "$1" > "$app/quality.new"
install -m600 scripts/fleet_backup.py "$app/scripts/"
printf '#!/bin/bash\nexec %q -IB %q --ssh-config %q "$@"\n' "$python" "$app/scripts/fleet_backup.py" "$1" > "$app/backup.new"
for name in quality backup; do
  chmod 700 "$app/$name.new"
  mv -T "$app/$name.new" "$app/$name"
done
install -m600 desktop/panai-{panel-backup,quality}.{service,timer} "$units/"
systemctl --user daemon-reload
systemctl --user enable --now panai-quality.timer panai-panel-backup.timer
systemctl --user restart panai-quality.timer panai-panel-backup.timer

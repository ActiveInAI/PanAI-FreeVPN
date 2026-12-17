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
install -m600 src/xray_transport_restore.py "$app/src/"
for name in quality backup; do
  install -m600 "scripts/fleet_$name.py" "$app/scripts/"
  {
    printf '#!/bin/bash\nexec %q -IB %q ' "$python" "$app/scripts/fleet_$name.py"
    if [[ "$name" == backup ]]; then printf '%s ' --ssh-config; fi
    printf '%q "$@"\n' "$1"
  } > "$app/$name.new"
  chmod 700 "$app/$name.new"
  mv -T "$app/$name.new" "$app/$name"
done
install -m600 desktop/panai-{panel-backup,quality}.{service,timer} "$units/"
systemctl --user daemon-reload
systemctl --user enable --now panai-quality.timer panai-panel-backup.timer
systemctl --user restart panai-quality.timer panai-panel-backup.timer

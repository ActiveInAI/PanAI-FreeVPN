#!/usr/bin/env bash
# Install the user-scoped operator console and weekly download schedule.
set -euo pipefail
umask 077
[[ $# == 2 && $EUID != 0 ]] || { echo '用法: install-fleet-center.sh INVENTORY SSH_CONFIG' >&2; exit 2; }
cd -- "$(dirname -- "$0")/.."
app="$HOME/.local/share/panai-fleet"
units="$HOME/.config/systemd/user"
desktop="$HOME/.local/share/applications"
python="${PANAI_PYTHON:-$HOME/.venvs/ai/bin/python}"
[[ -x "$python" ]]
for path in "$@"; do
  [[ "$path" = /* && -f "$path" && ! -L "$path" && -O "$path" && "$(stat -c %a "$path")" = 600 ]]
done
mkdir -p "$app/scripts" "$app/src" "$units" "$desktop"
install -m 600 scripts/{fleet_center,fleet_window,fleet_worker,ops_inventory}.py "$app/scripts/"
install -m 600 src/tray_observation.py "$app/src/"
{
  printf '#!/bin/bash\nexec %q -IB %q --inventory %q --ssh-config %q "$@"\n' "$python" "$app/scripts/fleet_center.py" "$1" "$2"
} > "$app/center.new"
chmod 700 "$app/center.new"
mv -T "$app/center.new" "$app/center"
install -m 600 desktop/panai-fleet.{timer,service} "$units/"
sed "s#\${HOME}#$HOME#g" desktop/panai-fleet.desktop > "$desktop/panai-fleet.desktop"
systemctl --user daemon-reload
systemctl --user enable --now panai-fleet.timer
systemctl --user restart panai-fleet.timer
systemctl --user show panai-fleet.timer -p NextElapseUSecRealtime -p ActiveState -p UnitFileState

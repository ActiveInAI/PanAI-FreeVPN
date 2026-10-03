#!/bin/bash
# Reviewed, fixed-source migration. This requires the CA owner's real sudo authentication.
set -euo pipefail
umask 077
ulimit -c 0
[ "${1:-}" = --confirm-migrate ] && [ "$#" = 1 ] || { echo 'Requires --confirm-migrate'; exit 1; }
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo 'Run sudo from the CA owner account'; exit 1; }
client_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
client_uid=$(id -u "$SUDO_USER")
ssh_cmd=(runuser -u "$SUDO_USER" -- ssh -F "$client_home/.ssh/config" -o BatchMode=yes -o ConnectTimeout=7 -o StrictHostKeyChecking=yes s2-pve)
user_systemctl=(runuser -u "$SUDO_USER" -- env "XDG_RUNTIME_DIR=/run/user/$client_uid" "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$client_uid/bus" systemctl --user)
stage=/root/archgpt-pki-migration-20261003
test -f /etc/credstore.encrypted/archgpt-ca-key.cred
test "$(openssl x509 -in /etc/archgpt-pki/ca.crt -outform DER | sha256sum | cut -d' ' -f1)" = 3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545
test -z "$(find /etc/archgpt-pki /var/lib/archgpt-pki -type l -print -quit)"
test -z "$(find /etc/archgpt-pki /var/lib/archgpt-pki -type f -iname '*key*' -print -quit)"
backup=/var/lib/panai-vpn-repair/20261003-pki-migration
test ! -e "$backup" || { echo 'Migration checkpoint exists; reconcile before retry'; exit 1; }
timeout 30 "${ssh_cmd[@]}" "set -eu; test ! -e /etc/archgpt-pki; test ! -e $stage/incoming.cred; test ! -e $stage/validation-pending.json; /usr/bin/python3 $stage/publish-root-crl.py --preflight"
install -d -m 700 "$backup"
systemctl is-enabled archgpt-root-crl.timer > "$backup/root-timer.before"
"${user_systemctl[@]}" is-enabled archgpt-internal-crl.timer > "$backup/user-timer.before"
phase=staging
recover_before_activation() {
    if [ "$phase" = staging ]; then
        systemctl start archgpt-root-crl.timer
        "${user_systemctl[@]}" start archgpt-internal-crl.timer
        echo 'FAILED before activation; original timers restored; stage requires reconciliation' >&2
    else
        echo 'FAILED activation outcome uncertain; old timers remain stopped; reconcile S2 before any retry' >&2
    fi
}
trap recover_before_activation ERR
systemctl stop archgpt-root-crl.timer
"${user_systemctl[@]}" stop archgpt-internal-crl.timer
test "$(systemctl show archgpt-root-crl.service -p ActiveState --value)" = inactive
test "$("${user_systemctl[@]}" show archgpt-internal-crl.service -p ActiveState --value)" = inactive
tar --numeric-owner -czf "$backup/public-database.before.tar.gz" -C / etc/archgpt-pki var/lib/archgpt-pki
timeout 30 "${ssh_cmd[@]}" "umask 077; mkdir -m 700 $stage/snapshot; tar --numeric-owner -xzf - -C $stage/snapshot" < "$backup/public-database.before.tar.gz"
# Plain key exists only in a pipe between authenticated root and fixed SSH target.
timeout 30 systemd-creds decrypt --name=ca-key /etc/credstore.encrypted/archgpt-ca-key.cred - |
    timeout 30 "${ssh_cmd[@]}" "umask 077; test ! -e $stage/incoming.cred; systemd-creds encrypt --with-key=host --name=ca-key - $stage/incoming.cred; chmod 400 $stage/incoming.cred"
phase=activating
timeout 60 "${ssh_cmd[@]}" "bash $stage/activate-root-crl-on-s2.sh"
systemctl disable archgpt-root-crl.timer
"${user_systemctl[@]}" disable archgpt-internal-crl.timer
trap - ERR
echo 'PASS migrated signer/publication to S2; Notebook timers disabled; original encrypted backup retained'

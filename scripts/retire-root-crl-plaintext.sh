#!/bin/bash
# Explicit final retirement after encrypted signer and publisher are verified.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo '需要 sudo 认证'; exit 1; }
[ "${1:-}" = --confirm-retire-plaintext ] || {
    echo 'Explicit --confirm-retire-plaintext is required'; exit 1;
}
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]
client_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
key="$client_home/.config/archgpt/ca/ca.key"
[ -f "$key" ] && [ ! -L "$key" ]
[ -s "$client_home/.config/archgpt/ca/ca.key.enc" ]
[ "$(stat -c '%a:%U' /etc/credstore.encrypted/archgpt-ca-key.cred)" = 400:root ]
recovered_pub=$(systemd-creds decrypt --name=ca-key /etc/credstore.encrypted/archgpt-ca-key.cred - | openssl pkey -pubout | sha256sum | cut -d' ' -f1)
expected_pub=$(openssl x509 -in /etc/archgpt-pki/ca.crt -pubkey -noout | sha256sum | cut -d' ' -f1)
[ "$recovered_pub" = "$expected_pub" ]
[ "$(systemctl show archgpt-root-crl.service -p Result --value)" = success ]
[ ! -e "$client_home/.local/state/archgpt-internal-crl/pending.json" ]
grep -Fq -- '--crl-source /etc/archgpt-pki/current.crl --publish-nas' "$client_home/.config/systemd/user/archgpt-internal-crl.service"
cmp /etc/archgpt-pki/current.crl "$client_home/.local/state/archgpt-internal-crl/current.crl"
openssl crl -inform DER -in /etc/archgpt-pki/current.crl -CAfile /etc/archgpt-pki/ca.crt -verify -noout
# Delete only this exact legacy file; never shred a WSL virtual disk.
rm -- "$key"
echo 'PASS legacy plaintext CA key file removed; encrypted credential and password-encrypted backup retained'

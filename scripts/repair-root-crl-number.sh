#!/bin/bash
# Recover the partially installed signer without recreating credentials or CA DB.
set -euo pipefail
umask 077
[ "$(id -u)" = 0 ] || { echo '需要 sudo 认证'; exit 1; }
number_file=/var/lib/archgpt-pki/crlnumber
for file in "$number_file" /etc/archgpt-pki/ca.crt /etc/archgpt-pki/openssl.cnf /etc/credstore.encrypted/archgpt-ca-key.cred /etc/systemd/system/archgpt-root-crl.service /etc/systemd/system/archgpt-root-crl.timer; do
    [ -f "$file" ] && [ ! -L "$file" ]
    [ "$(stat -c %U "$file")" = root ]
done
expected=3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545
[ "$(openssl x509 -in /etc/archgpt-pki/ca.crt -outform DER | sha256sum | cut -d' ' -f1)" = "$expected" ]
hex=$(cat "$number_file")
[[ "$hex" =~ ^[0-9A-Fa-f]+$ ]] || { echo 'Malformed CRL number requires manual review'; exit 1; }
if (( ${#hex} % 2 )); then
    backup="/var/lib/archgpt-pki/crlnumber.before-format-$(date +%Y%m%d-%H%M%S)"
    cp -p "$number_file" "$backup"
    printf '0%s\n' "$hex" > "$number_file"
    echo "NORMALIZED CRL number without resetting sequence; backup=$backup"
fi
chmod 644 /etc/systemd/system/archgpt-root-crl.service /etc/systemd/system/archgpt-root-crl.timer
systemctl start archgpt-root-crl.service
openssl crl -inform DER -in /etc/archgpt-pki/current.crl -CAfile /etc/archgpt-pki/ca.crt -verify -noout
systemctl enable --now archgpt-root-crl.timer
systemctl show archgpt-root-crl.service -p Result -p ExecMainStatus
echo 'PASS signer recovered; existing CA credential/database preserved; no plaintext retirement performed'

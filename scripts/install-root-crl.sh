#!/bin/bash
# Install a host-encrypted CA signing credential without rebooting anything.
set -euo pipefail
umask 077
[ "$(id -u)" = 0 ] || { echo '需要 sudo 认证'; exit 1; }
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo 'Run with sudo from the CA owner account'; exit 1; }
client_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
[ -d "$client_home" ] && [ "$client_home" != / ]
ca="$client_home/.config/archgpt/ca"
expected=3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545
for tool in openssl jq systemd-creds systemctl install; do command -v "$tool" >/dev/null; done
for name in ca.key ca.crt ca.key.enc revocations.json; do
    [ -f "$ca/$name" ] && [ ! -L "$ca/$name" ] || { echo 'CA source input invalid'; exit 1; }
done
[ "$(stat -c %a "$ca/ca.key")" = 600 ]
[ "$(jq -er .ca_sha256 "$ca/revocations.json")" = "$expected" ]
# Never silently discard any recorded revocations during the migration.
jq -e '.revoked | (type == "array" and length == 0)' "$ca/revocations.json" >/dev/null || {
    echo 'Existing revocations require explicit database migration'; exit 1;
}
fingerprint=$(openssl x509 -in "$ca/ca.crt" -outform DER | sha256sum | cut -d' ' -f1)
[ "$fingerprint" = "$expected" ]
keypub=$(openssl pkey -in "$ca/ca.key" -pubout | sha256sum | cut -d' ' -f1)
certpub=$(openssl x509 -in "$ca/ca.crt" -pubkey -noout | sha256sum | cut -d' ' -f1)
[ "$keypub" = "$certpub" ]
for target in /etc/archgpt-pki /var/lib/archgpt-pki /etc/credstore.encrypted/archgpt-ca-key.cred /etc/systemd/system/archgpt-root-crl.service /etc/systemd/system/archgpt-root-crl.timer; do
    [ ! -e "$target" ] || { echo "Existing destination requires review: $target"; exit 1; }
done
number=$(jq -er '.crl_number | select(type=="number" and .>=0 and .<2147483647 and .==floor)' "$client_home/.local/state/archgpt-internal-crl/status.json")
install -d -o root -g root -m 755 /etc/archgpt-pki
if [ ! -d /etc/credstore.encrypted ]; then install -d -o root -g root -m 700 /etc/credstore.encrypted; fi
install -d -o root -g root -m 700 /var/lib/archgpt-pki
install -o root -g root -m 644 "$ca/ca.crt" /etc/archgpt-pki/ca.crt
# Encryption binds this blob to root's host secret. No plaintext copy is made.
systemd-creds encrypt --with-key=host --name=ca-key "$ca/ca.key" /etc/credstore.encrypted/archgpt-ca-key.cred
chmod 400 /etc/credstore.encrypted/archgpt-ca-key.cred
: > /var/lib/archgpt-pki/index.txt
printf -v next_hex '%X' "$((number+1))"
if (( ${#next_hex} % 2 )); then next_hex="0$next_hex"; fi
printf '%s\n' "$next_hex" > /var/lib/archgpt-pki/crlnumber
cat > /etc/archgpt-pki/openssl.cnf <<'EOF'
[ca]
default_ca=authority
[authority]
database=/var/lib/archgpt-pki/index.txt
certificate=/etc/archgpt-pki/ca.crt
private_key=$ENV::CREDENTIALS_DIRECTORY/ca-key
default_md=sha256
default_crl_days=7
crlnumber=/var/lib/archgpt-pki/crlnumber
crl_extensions=crl_extensions
[crl_extensions]
authorityKeyIdentifier=keyid:always
EOF
chmod 644 /etc/archgpt-pki/openssl.cnf
cat > /etc/systemd/system/archgpt-root-crl.service <<'EOF'
[Unit]
Description=Sign internal CA CRL using host-encrypted credential
[Service]
Type=oneshot
User=root
UMask=0077
LoadCredentialEncrypted=ca-key:/etc/credstore.encrypted/archgpt-ca-key.cred
ExecStart=/usr/bin/openssl ca -batch -config /etc/archgpt-pki/openssl.cnf -gencrl -out /var/lib/archgpt-pki/ca.crl.pem
ExecStart=/usr/bin/openssl crl -in /var/lib/archgpt-pki/ca.crl.pem -CAfile /etc/archgpt-pki/ca.crt -verify -noout
ExecStart=/usr/bin/openssl crl -in /var/lib/archgpt-pki/ca.crl.pem -outform DER -out /var/lib/archgpt-pki/current.crl
ExecStart=/usr/bin/install -o root -g root -m 644 /var/lib/archgpt-pki/current.crl /etc/archgpt-pki/.current.crl.new
ExecStart=/usr/bin/mv -f /etc/archgpt-pki/.current.crl.new /etc/archgpt-pki/current.crl
TimeoutStartSec=30s
LimitCORE=0
PrivateNetwork=true
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/archgpt-pki /etc/archgpt-pki
EOF
cat > /etc/systemd/system/archgpt-root-crl.timer <<'EOF'
[Unit]
Description=Refresh encrypted-credential internal CRL daily
[Timer]
OnCalendar=*-*-* 03:10:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
chmod 644 /etc/systemd/system/archgpt-root-crl.service /etc/systemd/system/archgpt-root-crl.timer
systemd-analyze verify /etc/systemd/system/archgpt-root-crl.service /etc/systemd/system/archgpt-root-crl.timer
systemctl daemon-reload
systemctl start archgpt-root-crl.service
systemctl enable --now archgpt-root-crl.timer
systemctl show archgpt-root-crl.service -p Result -p ExecMainStatus
echo 'PASS encrypted root signer deployed; original plaintext not deleted'
echo 'Next: install-crl-client.py, verify strict Windows curl, then explicitly retire plaintext'

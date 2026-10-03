#!/bin/bash
# Fixed S2 destination, staged input only; invoked after genuine source sudo authentication.
set -euo pipefail
umask 077
ulimit -c 0
[ "$(id -u)" = 0 ]
stage=/root/archgpt-pki-migration-20261003
test -f "$stage/incoming.cred"
test -d "$stage/snapshot/etc/archgpt-pki"
for target in /etc/archgpt-pki /var/lib/archgpt-pki /etc/credstore.encrypted/archgpt-ca-key.cred /etc/systemd/system/archgpt-root-crl.service /etc/systemd/system/archgpt-root-crl.timer /etc/systemd/system/archgpt-public-crl.service /etc/systemd/system/archgpt-public-crl.timer; do
    test ! -e "$target" || { echo 'Destination exists; reconciliation required'; exit 1; }
done
ca="$stage/snapshot/etc/archgpt-pki/ca.crt"
test "$(openssl x509 -in "$ca" -outform DER | sha256sum | cut -d' ' -f1)" = 3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545
actual=$(systemd-creds decrypt --name=ca-key "$stage/incoming.cred" - | openssl pkey -pubout -outform DER | sha256sum | cut -d' ' -f1)
expected=$(openssl x509 -in "$ca" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
test "$actual" = "$expected"
cp -a "$stage/snapshot/etc/archgpt-pki" /etc/archgpt-pki
cp -a "$stage/snapshot/var/lib/archgpt-pki" /var/lib/archgpt-pki
if [ ! -d /etc/credstore.encrypted ]; then install -d -m 700 /etc/credstore.encrypted; fi
install -m 400 "$stage/incoming.cred" /etc/credstore.encrypted/archgpt-ca-key.cred
install -m 644 "$stage/s4-host-pins" /etc/archgpt-pki/s4-host-pins
install -d -m 755 /usr/local/lib/archgpt-pki
install -m 700 "$stage/publish-root-crl.py" /usr/local/lib/archgpt-pki/publish-root-crl.py
cat > /etc/systemd/system/archgpt-root-crl.service <<'EOF'
[Unit]
Description=Sign internal CRL with host-encrypted CA credential
[Service]
Type=oneshot
User=root
UMask=0077
LoadCredentialEncrypted=ca-key:/etc/credstore.encrypted/archgpt-ca-key.cred
ExecStart=/usr/bin/openssl ca -batch -config /etc/archgpt-pki/openssl.cnf -gencrl -out /var/lib/archgpt-pki/ca.crl.pem
ExecStart=/usr/bin/openssl crl -in /var/lib/archgpt-pki/ca.crl.pem -CAfile /etc/archgpt-pki/ca.crt -verify -noout
ExecStart=/usr/bin/openssl crl -in /var/lib/archgpt-pki/ca.crl.pem -outform DER -out /var/lib/archgpt-pki/current.crl
ExecStart=/usr/bin/install -m 644 /var/lib/archgpt-pki/current.crl /etc/archgpt-pki/.current.crl.new
ExecStart=/usr/bin/mv -f /etc/archgpt-pki/.current.crl.new /etc/archgpt-pki/current.crl
TimeoutStartSec=30
LimitCORE=0
PrivateNetwork=true
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/archgpt-pki /etc/archgpt-pki
EOF
cat > /etc/systemd/system/archgpt-root-crl.timer <<'EOF'
[Timer]
OnCalendar=*-*-* 03:10:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/archgpt-public-crl.service <<'EOF'
[Unit]
Description=Publish public signed CRL to restricted NAS receiver
After=network-online.target archgpt-root-crl.service
[Service]
Type=oneshot
User=root
UMask=0077
ExecStart=/usr/bin/python3 /usr/local/lib/archgpt-pki/publish-root-crl.py
TimeoutStartSec=55
LimitCORE=0
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/archgpt-pki
EOF
cat > /etc/systemd/system/archgpt-public-crl.timer <<'EOF'
[Timer]
OnCalendar=*-*-* 03:15:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemd-analyze verify /etc/systemd/system/archgpt-root-crl.service /etc/systemd/system/archgpt-public-crl.service
systemctl daemon-reload
/usr/bin/python3 /usr/local/lib/archgpt-pki/publish-root-crl.py --preflight
systemctl start archgpt-root-crl.service
systemctl start archgpt-public-crl.service
systemctl enable --now archgpt-root-crl.timer archgpt-public-crl.timer
echo 'PASS S2 signer and public publisher activated; no reboot'

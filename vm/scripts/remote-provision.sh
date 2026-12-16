#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# broadcastd.c this box's own Docker build compiles, no Docker anywhere
# -- a direct translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Hastad-NoPad-E3!"  # fixed/narrative -- same value the Hastad broadcast attack leaks out of the OPS envelope (matches the Docker build exactly)

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Ironveil Systems Broadcast relay service..."

echo "== Compiling broadcastd =="
sudo gcc -O2 -o /opt/broadcastd /tmp/broadcastd.c -lssl -lcrypto
sudo strip /opt/broadcastd

echo "== Binary-patching flag 2 into the compiled broadcastd =="
sudo python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/broadcastd", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/broadcastd", "wb") as f:
    f.write(data)
PYEOF
sudo chmod 755 /opt/broadcastd

echo "== svc_broadcast account (also the SSH foothold) =="
sudo id -u svc_broadcast >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_broadcast
echo "svc_broadcast:${SVC_PASSWORD}" | sudo chpasswd

echo "== svc_broadcast's home: SSH foothold (flag 6) + privesc hint (flag 7) =="
HOME_DIR="/home/svc_broadcast"
flag 6 | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Raised this on the crypto-team channel again: broadcastd signs off
  every firmware-update command to ALL field units with the SAME
  plaintext, and every unit gets its own RSA modulus but the SAME
  e=3 and NO padding. That's not a key-recovery risk, it's worse --
  anyone who grabs three ciphertexts of the same broadcast can skip
  the key entirely (CRT + integer cube root, Hastad's attack, nothing
  exotic). Lead engineer's reply: "e=3 is still unbroken RSA." That's
  true and also not the point.
- IT gave me passwordless sudo on 'find' ages ago so I can clean up
  rotated broadcast logs without bugging ops for root. Never got
  around to asking for anything narrower.

Flag 7: $(flag 7)
EOF
sudo chown -R svc_broadcast:svc_broadcast "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only log, reachable via the 'find' GTFOBins trick (flag 8) =="
sudo mkdir -p /var/log
sudo tee /var/log/broadcast_ops.log >/dev/null <<EOF
[ops] broadcastd still ships the SAME firmware-update plaintext to every
[ops] recipient, individually RSA-e3-encrypted with no padding
[ops] svc_broadcast password unchanged since provisioning

Flag 8: $(flag 8)
EOF
sudo chown root:root /var/log/broadcast_ops.log
sudo chmod 600 /var/log/broadcast_ops.log

echo "== sudoers: svc_broadcast may run 'find' as root, no password =="
echo "svc_broadcast ALL=(ALL) NOPASSWD: /usr/bin/find" | sudo tee /etc/sudoers.d/svc_broadcast >/dev/null
sudo chmod 440 /etc/sudoers.d/svc_broadcast

echo "== Post-escalation checkpoint (flag 9) + final root flag (flag 10) =="
sudo mkdir -p /root
sudo tee /root/audit_notes.txt >/dev/null <<EOF
SecureMail's finding was a correct cipher undone by an operational
side channel -- the math was right and it didn't matter. Broadcast is
the opposite failure: the math itself is wrong for how it's being
used. RSA with e=3 is not broken by factoring or brute force here --
it's broken by reuse. The SAME plaintext, encrypted under the SAME
small exponent, to three or more recipients with distinct moduli, is
recoverable by anyone with a Python interpreter: Chinese Remainder
Theorem to combine the ciphertexts, then an ordinary integer cube
root. No private key on either side of that attack, ever. "e=3 is
still unbroken RSA" misses that the broadcast setting is a different
problem than factoring N -- and it has been known and named since
Hastad described it decades before this daemon shipped.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/audit_notes.txt

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for broadcastd =="
sudo tee /etc/systemd/system/broadcastd.service >/dev/null <<EOF
[Unit]
Description=Ironveil Broadcast firmware-update relay daemon
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
ExecStart=/opt/broadcastd
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable broadcastd
sudo systemctl restart broadcastd

echo "== Enabling SSH password auth for svc_broadcast only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-broadcast-password-auth.conf >/dev/null <<'EOF'
Match User svc_broadcast
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-broadcast-password-auth.conf
sudo sshd -t

# Same sshd socket-activation gotcha confirmed elsewhere on this
# platform: kill any stray listener before restarting, or roughly half
# of new connections can be served by a stale process running an old
# sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."

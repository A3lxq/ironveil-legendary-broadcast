#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Hastad-NoPad-E3!"  # fixed/narrative -- same value the Hastad broadcast attack leaks out of the OPS envelope

echo "[*] Initializing Ironveil Systems Broadcast relay service..."

# --- Binary-patch flag 2 into the compiled broadcastd, now that --------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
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
chmod 755 /opt/broadcastd

# --- Linux account (also the SSH foothold) ------------------------------
if ! id svc_broadcast &>/dev/null; then
    useradd -m -s /bin/bash svc_broadcast
fi
echo "svc_broadcast:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_broadcast's home: SSH foothold (flag 6) + privesc hint (flag 7) -
HOME_DIR="/home/svc_broadcast"
echo "$(flag 6)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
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
chown -R svc_broadcast:svc_broadcast "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'find' GTFOBins trick before --
# --- going for a full root shell (flag 8) -------------------------------
mkdir -p /var/log
cat << EOF > /var/log/broadcast_ops.log
[ops] broadcastd still ships the SAME firmware-update plaintext to every
[ops] recipient, individually RSA-e3-encrypted with no padding
[ops] svc_broadcast password unchanged since provisioning

Flag 8: $(flag 8)
EOF
chown root:root /var/log/broadcast_ops.log
chmod 600 /var/log/broadcast_ops.log

# --- sudoers: svc_broadcast may run 'find' as root, no password -------
cat << 'EOF' > /etc/sudoers.d/svc_broadcast
svc_broadcast ALL=(ALL) NOPASSWD: /usr/bin/find
EOF
chmod 440 /etc/sudoers.d/svc_broadcast

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) --
mkdir -p /root
cat << EOF > /root/audit_notes.txt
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
chmod 600 /root/audit_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A
service ssh start
exec /opt/broadcastd

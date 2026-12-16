# Ironveil Systems -- Broadcast

![banner](banner.jpeg)

**Difficulty: Legendary tier.** The sixth box of **Ironveil Systems**,
an 8-tier reverse-engineering/cryptography game -- a separate ladder
from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols, climbing
toward a full protocol-and-binary compromise in later tiers.

This box: a custom TCP service (`broadcastd`) that pushes a firmware-
update command out to multiple field-radio "recipients," encrypting
it individually to each one with textbook RSA -- a real public
modulus per recipient, no shared primes, nothing sloppy about key
generation itself. The flaw is the exponent and the padding: every
recipient shares the same fixed public exponent **e=3**, and
encryption is raw `m^3 mod N` with **no padding at all**. Because the
SAME plaintext is broadcast byte-for-byte identical to every
recipient, collecting ciphertexts for that message under three or
more distinct, pairwise-coprime moduli is enough to recover it
completely -- combine them with the Chinese Remainder Theorem into one
value mod `N1*N2*N3`, then take an ordinary integer cube root. No
private key, no factoring, no brute force, ever. This is Hastad's
broadcast attack, described in 1988 and still exactly this effective
against exactly this mistake.

Reverse-engineer the stripped binary (`objdump`/Ghidra/radare2, or
just `strings`) to confirm the scheme really is RSA/e=3/no-padding and
to find the protocol commands, then query the live service for at
least three recipients' `(N, ciphertext)` pairs for the same broadcast
round -- first a minimal three-recipient warm-up round, then the real
five-recipient firmware-update round that leaks an operator
credential. Run the real CRT-plus-cube-root attack yourself (plain
Python; `scripts/hastad_attack.py` is a worked reference, not a
black-box solver you can run blind without understanding the
protocol). The recovered credential is used for an SSH foothold and a
sudo/GTFOBins (`find`) privilege escalation. 10 real flags, no decoys.

> "e=3 is still unbroken RSA." -- see [`STORY.md`](STORY.md) for the
> full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/broadcastd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-legendary-broadcast/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-legendary-broadcast:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7443:7443 -p 22:22 \
    ctf-boxes/ironveil-legendary-broadcast:latest
```

You'll need a disassembler (Ghidra, radare2) or `objdump -d`/`-s` (and
plain `strings`) to confirm the scheme is textbook RSA with e=3 and no
padding and to find the `LIST`/`RECIPIENT <id>` protocol commands, and
a way to speak the raw TCP protocol (`nc`, or Python's socket module,
or `scripts/hastad_attack.py` as a worked reference) to collect at
least three `(N, ciphertext)` pairs for the same broadcast round and
run the actual CRT + integer-cube-root attack -- no exotic
cryptanalysis, just Hastad's broadcast attack, applied for real
against a live service.

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file

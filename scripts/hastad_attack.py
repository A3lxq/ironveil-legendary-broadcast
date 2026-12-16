#!/usr/bin/env python3
"""Hastad's broadcast attack against broadcastd's RECIPIENT command.

broadcastd (see docker/broadcastd.c) encrypts the SAME plaintext message
to every recipient in a "round" (TEST or OPS), individually, using
textbook RSA with a shared public exponent e=3 and NO padding:

    C_i = m^3 mod N_i

Each recipient has its own distinct public modulus N_i, but the
underlying message m is identical across all of them. Collect any
three (or more) distinct (N_i, C_i) pairs for the same round, combine
them with CRT into one value mod N1*N2*N3, and take the exact integer
cube root -- that recovers m with ZERO private-key knowledge, no
factoring, no brute force. This is the textbook Hastad broadcast
attack; it only works because the same message is broadcast unpadded
to 3+ recipients under a small shared exponent.

Standalone CLI: connects to a live broadcastd, fetches N/C for the
requested recipient ids (defaults to the first 3 of the requested
round), runs the attack, and prints the recovered plaintext.
"""
import socket
import sys


class Client:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.rf = self.sock.makefile("rb")
        self._drain_banner()

    def _drain_banner(self):
        # Banner ends with the "Commands: ..." line, always.
        while True:
            line = self.rf.readline()
            if not line or line.startswith(b"Commands:"):
                break

    def cmd(self, line, nlines):
        self.sock.sendall(line.encode() + b"\n")
        out = b""
        for _ in range(nlines):
            chunk = self.rf.readline()
            if not chunk:
                break
            out += chunk
        return out.decode(errors="replace")

    def recipient(self, rid):
        reply = self.cmd(f"RECIPIENT {rid}", 4)
        n = c = None
        for ln in reply.splitlines():
            if ln.startswith("N:"):
                n = int(ln.split(":", 1)[1].strip(), 16)
            elif ln.startswith("C:"):
                c = int(ln.split(":", 1)[1].strip(), 16)
        if n is None or c is None:
            raise RuntimeError(f"bad RECIPIENT reply for {rid!r}: {reply!r}")
        return n, c


def iroot(n, k):
    """Exact integer k-th root of n via Newton's method (no external
    bignum library required -- CPython ints are already arbitrary
    precision)."""
    if n < 0:
        raise ValueError("n must be non-negative")
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            return x
        x = y


def crt_combine(pairs):
    """pairs: list of (N_i, C_i), pairwise coprime moduli. Returns
    (x, N) such that x = C_i mod N_i for every i, with 0 <= x < N,
    N = product(N_i). Garner-free sum formula using Python's built-in
    pow(base, -1, mod) modular inverse."""
    N = 1
    for n_i, _ in pairs:
        N *= n_i
    x = 0
    for n_i, c_i in pairs:
        m_i = N // n_i
        x += c_i * m_i * pow(m_i, -1, n_i)
    return x % N, N


def hastad_recover(pairs):
    """pairs: >=3 (N_i, C_i) pairs for the SAME m, e=3, pairwise
    coprime moduli, with m^3 < product(N_i) (guaranteed here since
    m is far smaller than any single N_i). Returns the recovered
    message bytes."""
    if len(pairs) < 3:
        raise ValueError("need at least 3 (N, C) pairs for e=3")
    x, N = crt_combine(pairs[:3])
    m = iroot(x, 3)
    assert m ** 3 == x, "CRT value is not a perfect cube -- wrong pairs or padding present"
    nbytes = (m.bit_length() + 7) // 8
    return m.to_bytes(nbytes, "big")


def main():
    if len(sys.argv) < 4:
        print("usage: hastad_attack.py <host> <port> <TEST|OPS> [id id id ...]", file=sys.stderr)
        sys.exit(2)
    host, port, round_name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    explicit_ids = sys.argv[4:]

    client = Client(host, port)
    if explicit_ids:
        ids = explicit_ids
    elif round_name.upper() == "TEST":
        ids = ["TEST-A", "TEST-B", "TEST-C"]
    elif round_name.upper() == "OPS":
        ids = ["OPS-1", "OPS-2", "OPS-3"]
    else:
        ids = []
    if len(ids) < 3:
        print(f"need >=3 recipient ids for round {round_name!r}, got {ids}", file=sys.stderr)
        sys.exit(1)

    pairs = []
    for rid in ids:
        n, c = client.recipient(rid)
        pairs.append((n, c))
        print(f"[*] {rid}: N={n.bit_length()} bits, C={c.bit_length()} bits", file=sys.stderr)

    pt = hastad_recover(pairs)
    sys.stdout.buffer.write(pt)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

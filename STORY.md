# Case File 6: Broadcast

*"The math was finally right. It didn't matter."* That was SecureMail.
Wren Castellano closed that file expecting the next one to be more of
the same -- a correct primitive undone by something operational,
bolted on afterward. Broadcast broke that pattern in the other
direction: this time the primitive itself is being used wrong, in a
way that's been in every applied-crypto textbook since 1988.

Broadcast is the firmware-update channel behind Ironveil's encrypted
field radios -- the thing that pushes a signed update command out to
every unit in a region, all at once, each one individually encrypted
to that unit's own key so a compromised radio can't replay the update
onto a different one. On paper, reasonable design. In the disassembly,
Wren found the daemon generates one RSA public modulus per recipient
-- real, distinct, no shared primes, nothing sloppy about the
key-generation step itself. And it uses e=3 for all of them.

That's not automatically fatal. e=3 alone is a performance choice: a
field radio with no modular-exponentiation hardware can still do a
"low exponent" RSA operation in software fast enough to matter, and
plenty of real systems have used it without getting broken for it. The
lead engineer's note in the design doc even anticipated the obvious
objection: *"e=3 is still unbroken RSA."* True. Also not the question
that matters here.

The question is what happens when the SAME plaintext goes out,
unpadded, to three or more of those recipients. Wren didn't need the
key -- any of them -- to answer it. Collect three ciphertexts of one
broadcast under three different moduli, combine them with the Chinese
Remainder Theorem into a single value mod N1*N2*N3, and take an
ordinary integer cube root. That's it. No factoring, no brute force,
no private key ever touched on either side of the attack. Hastad
published this in 1988. It is not new, not subtle, and not something
"e=3 is still unbroken RSA" has any answer for -- because it was never
an attack on RSA. It's an attack on reusing the same message across
recipients with no padding to make each ciphertext look different.
OAEP -- randomized padding -- would have killed this for free. Nobody
added it, because nobody on the crypto team thought of e=3 as the
part of the design that needed a second look.

Wren's note this time is shorter than SecureMail's, and angrier:
*broadcasting the same command to three recipients under a shared
low exponent is not a hardness assumption. It's a format string for
anyone who passed an undergraduate crypto course.*

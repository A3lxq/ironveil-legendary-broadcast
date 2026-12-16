/*
 * broadcastd -- Ironveil Systems "Broadcast" encrypted-radio firmware-
 * update relay daemon, v1. Rolled in-house, same as everything else
 * here: every outbound firmware-update command is RSA-encrypted,
 * individually, to each field unit that needs to receive it.
 *
 * The crypto team's reasoning (straight from the design doc Wren
 * pulled during the audit): "RSA is RSA -- it's the same hard problem
 * whether you use e=3 or e=65537, and e=3 means every field radio's
 * firmware can do the encryption check in software without a modular
 * exponentiation co-processor." That's true about the *hardness* of
 * factoring. It is not true about the *safety* of using e=3 with no
 * padding to encrypt the SAME command to more than two recipients.
 *
 * Every recipient gets its own distinct RSA public modulus N_i, all
 * sharing the same fixed public exponent e=3. Encryption is raw
 * textbook RSA -- c = m^3 mod N_i, no OAEP, no PKCS#1 v1.5, no
 * randomized padding of any kind. Because the SAME plaintext firmware
 * command is broadcast byte-for-byte identical to every recipient,
 * anyone who collects ciphertexts for the same message under three
 * (or more) pairwise-coprime moduli can combine them via CRT and take
 * an ordinary integer cube root to recover the plaintext outright --
 * Hastad's broadcast attack. No private key, no factoring, no brute
 * force: just arithmetic anyone can run in plain Python.
 *
 * CTF_SECRET/CTF_BOX_ID are read once at startup and used to derive
 * flags via the same HMAC-SHA256 scheme as flags/generate_flags.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/bn.h>

#define PORT 7443
#define NBITS 1536     /* RSA modulus size per recipient, bits */
#define PBITS (NBITS/2) /* each prime's size, bits */
#define NUM_TEST 3
#define NUM_OPS 5
#define NUM_RECIPIENTS (NUM_TEST + NUM_OPS)

/* Fixed/narrative -- the SAME value the Hastad broadcast attack leaks
 * out of the OPS envelope's recovered plaintext. entrypoint.sh sets
 * this exact Linux account password too. */
static const char *SVC_PASSWORD = "Hastad-NoPad-E3!";

/* Left in from a pre-audit debug build -- never referenced by any real
 * logic, but still linked into .rodata, so `strings` on the binary
 * finds it with zero reversing required. Confirms the scheme and
 * attack in the engineers' own words. The flag substring is exactly
 * 15 bytes ("HLC{" + 10 hex chars + "}"), same binary-patch trick as
 * every other Ironveil daemon: entrypoint.sh patches it in place once
 * CTF_SECRET is actually known. */
static const char *DEBUG_BUILD_TAG =
    "scheme=rsa-textbook e=3 padding=none attack=hastad-broadcast-crt HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-legendary-broadcast";
static time_t START_TIME;

typedef struct {
    char id[16];
    BIGNUM *N;
    BIGNUM *C;
} recipient_t;

static recipient_t recipients[NUM_RECIPIENTS];

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

/* Generates an RSA modulus N = p*q suitable for a fixed public
 * exponent e=3: both p-1 and q-1 must be coprime to 3, or e=3 would
 * not be a valid public exponent against that prime's factor. This
 * has no bearing on the broadcast attack itself (which needs no
 * private key on either side) -- it is simply what makes each N a
 * textbook-valid RSA-e3 public modulus in the first place. */
static void gen_pubkey_e3(BIGNUM *N, BN_CTX *ctx) {
    BIGNUM *p = BN_new(), *q = BN_new(), *t = BN_new(), *g = BN_new();
    BIGNUM *e3 = BN_new(), *one = BN_new();
    BN_set_word(e3, 3);
    BN_one(one);

    for (;;) {
        if (!BN_generate_prime_ex(p, PBITS, 0, NULL, NULL, NULL)) continue;
        BN_sub(t, p, one);
        BN_gcd(g, t, e3, ctx);
        if (BN_is_one(g)) break;
    }
    for (;;) {
        if (!BN_generate_prime_ex(q, PBITS, 0, NULL, NULL, NULL)) continue;
        if (BN_cmp(p, q) == 0) continue;
        BN_sub(t, q, one);
        BN_gcd(g, t, e3, ctx);
        if (BN_is_one(g)) break;
    }
    BN_mul(N, p, q, ctx);

    BN_free(p); BN_free(q); BN_free(t); BN_free(g); BN_free(e3); BN_free(one);
}

/* Raw/textbook RSA encryption, e=3, NO padding of any kind: C = m^3
 * mod N, where m is simply the message bytes interpreted as a
 * big-endian integer. This -- not the cipher's hardness -- is the
 * actual bug: the same m encrypted under >=3 pairwise-coprime moduli
 * with a shared small e is recoverable via Hastad's broadcast attack
 * without ever touching a private key. */
static void rsa_encrypt_e3(BIGNUM *C, const unsigned char *msg, size_t len,
                            const BIGNUM *N, BN_CTX *ctx) {
    BIGNUM *m = BN_bin2bn(msg, (int)len, NULL);
    BIGNUM *e3 = BN_new();
    BN_set_word(e3, 3);
    BN_mod_exp(C, m, e3, N, ctx);
    BN_free(m);
    BN_free(e3);
}

static recipient_t *find_recipient(const char *id) {
    for (int i = 0; i < NUM_RECIPIENTS; i++) {
        if (strcmp(recipients[i].id, id) == 0) return &recipients[i];
    }
    return NULL;
}

static void handle_client(int fd) {
    char f1[64], f3[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(3, f3, sizeof(f3));

    char banner[896];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL BROADCAST v1 ===\n"
        "Encrypted multi-recipient firmware-update relay. Authorized staff only.\n"
        "Cipher: RSA (textbook), e=3, no padding (in-house, first external audit in progress).\n"
        "Every LIST'd recipient receives the SAME broadcast command, encrypted\n"
        "individually under its own public modulus.\n"
        "Recon flag: %s\n"
        "Commands: HELP, STATUS, LIST, RECIPIENT <id>\n",
        f1);
    send_line(fd, banner);

    char buf[256];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) n--;
        buf[n] = '\0';

        char reply[2048];
        char cmd[32] = {0}, arg[32] = {0};
        sscanf(buf, "%31s %31[^\n]", cmd, arg);

        if (strcmp(cmd, "HELP") == 0) {
            snprintf(reply, sizeof(reply),
                "STATUS                -- service health + uptime\n"
                "LIST                  -- list broadcast recipients and their round\n"
                "RECIPIENT <id>        -- fetch a recipient's RSA public modulus N and\n"
                "                         its ciphertext C for the current broadcast (hex)\n");
        } else if (strcmp(cmd, "STATUS") == 0) {
            long uptime = (long)(time(NULL) - START_TIME);
            snprintf(reply, sizeof(reply),
                "Status: NOMINAL.\nuptime_seconds: %ld\nFlag: %s\n", uptime, f3);
        } else if (strcmp(cmd, "LIST") == 0) {
            char *p = reply;
            size_t rem = sizeof(reply);
            int w = snprintf(p, rem, "recipients:\n");
            p += w; rem -= w;
            for (int i = 0; i < NUM_RECIPIENTS; i++) {
                const char *round = (i < NUM_TEST) ? "TEST" : "OPS";
                w = snprintf(p, rem, "  %-8s round=%s\n", recipients[i].id, round);
                p += w; rem -= w;
            }
        } else if (strcmp(cmd, "RECIPIENT") == 0) {
            recipient_t *r = find_recipient(arg);
            if (!r) {
                snprintf(reply, sizeof(reply), "ERR unknown recipient id (see LIST)\n");
            } else {
                char *nhex = BN_bn2hex(r->N);
                char *chex = BN_bn2hex(r->C);
                snprintf(reply, sizeof(reply), "id: %s\ne: 3\nN: %s\nC: %s\n",
                          r->id, nhex, chex);
                OPENSSL_free(nhex);
                OPENSSL_free(chex);
            }
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN COMMAND\n");
        }
        write(fd, reply, strlen(reply));
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    START_TIME = time(NULL);

    char f4[64], f5[64];
    hlc_flag(4, f4, sizeof(f4));
    hlc_flag(5, f5, sizeof(f5));

    char test_msg[96];
    int test_len = snprintf(test_msg, sizeof(test_msg), "BCAST-TEST-OK:%s", f4);

    char ops_msg[256];
    int ops_len = snprintf(ops_msg, sizeof(ops_msg),
        "FIRMWARE-UPDATE-CMD\n"
        "TARGET: ALL-FIELD-UNITS\n"
        "AUTH USER: svc_broadcast\n"
        "AUTH PASS: %s\n"
        "FLAG: %s\n", SVC_PASSWORD, f5);

    fprintf(stderr, "[*] Generating %d RSA-e3 public keys (%d-bit modulus each)...\n",
            NUM_RECIPIENTS, NBITS);
    BN_CTX *ctx = BN_CTX_new();
    int idx = 0;
    for (int i = 0; i < NUM_TEST; i++) {
        snprintf(recipients[idx].id, sizeof(recipients[idx].id), "TEST-%c", 'A' + i);
        recipients[idx].N = BN_new();
        recipients[idx].C = BN_new();
        gen_pubkey_e3(recipients[idx].N, ctx);
        rsa_encrypt_e3(recipients[idx].C, (unsigned char *)test_msg, (size_t)test_len,
                        recipients[idx].N, ctx);
        idx++;
    }
    for (int i = 0; i < NUM_OPS; i++) {
        snprintf(recipients[idx].id, sizeof(recipients[idx].id), "OPS-%d", i + 1);
        recipients[idx].N = BN_new();
        recipients[idx].C = BN_new();
        gen_pubkey_e3(recipients[idx].N, ctx);
        rsa_encrypt_e3(recipients[idx].C, (unsigned char *)ops_msg, (size_t)ops_len,
                        recipients[idx].N, ctx);
        idx++;
    }
    BN_CTX_free(ctx);
    fprintf(stderr, "[*] Ready: %d TEST recipients, %d OPS recipients.\n", NUM_TEST, NUM_OPS);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "broadcastd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}

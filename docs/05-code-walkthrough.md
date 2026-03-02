# 05 — Code Walkthrough

A line-by-line explanation of every module, every design decision, and
every C/Unix technique used.

---

## 1. `core/protocol.h` — The Shared Contract

This header is included by every compilation unit.  It defines the
**shared language** that client, server, and even the MITM proxy agree on.

### Constants

```c
#define PROTOCOL_VERSION  1
```

A version byte prevents accidental interoperability between different
protocol revisions.  If we later change the message format, the server
can reject INIT messages with an unexpected version.  Real IKEv2 uses
a 4-byte major.minor version in its header.

```c
#define ALGO_CLASSICAL  0x01
#define ALGO_HYBRID     0x02
```

These are **bitmask values**, not enumerations.  That's why they are
powers of two (1, 2) rather than sequential (1, 2, 3).  A bitmask
allows expressing combinations: `ALGO_CLASSICAL | ALGO_HYBRID = 0x03`
means "I support both."  You test individual bits with `&`:

```c
if (algos & ALGO_HYBRID)   // tests bit 1
```

And clear bits with `&= ~`:

```c
algos &= ~ALGO_HYBRID;    // clear bit 1, keep bit 0
```

This bitwise idiom is fundamental to C systems programming and directly
mirrors how real protocol negotiation bitmasks work.

### Packed Structures

```c
typedef struct __attribute__((packed)) {
    uint8_t  version;
    uint8_t  supported_algos;
    uint8_t  pubkey[KEY_LEN];
    uint8_t  nonce[NONCE_LEN];
} init_msg_t;
```

**Why `__attribute__((packed))`?**

Without this attribute, the C compiler is free to insert **padding bytes**
between struct fields for alignment.  For example, on a 64-bit platform,
after two `uint8_t` fields the compiler might add 6 bytes of padding to
align the next field to an 8-byte boundary.

This would be catastrophic for a network protocol:
- The struct would be larger than expected
- The byte layout would differ between architectures
- The transcript hash would hash padding bytes that vary by platform

`packed` guarantees: no padding, fields are laid out consecutively, and
`sizeof(init_msg_t)` is exactly `1 + 1 + 32 + 32 = 66`.

**When do you use packed?**  Whenever a C struct represents an on-wire
binary format.  This is standard practice in network protocol
implementations, kernel headers, and binary file format parsers.

**The trade-off:**  packed structures may cause unaligned memory accesses,
which are slower (or even illegal on some architectures).  On x86/x64
this is fine.  On ARM or MIPS, the compiler emits byte-by-byte loads
automatically.

### `hex_dump()` — Debugging Tool

```c
void hex_dump(const char *label, const uint8_t *data, size_t len);
```

This is defined in `messages.c`.  It prints cryptographic values in
hexadecimal format:

```
  pubkey_i              : 7a3b9f...
```

The `%-22s` format left-aligns the label in a 22-character column, keeping
all hex values aligned.  This is a small quality-of-life detail that makes
debugging output readable when multiple values are printed consecutively.

---

## 2. `core/crypto.c` — OpenSSL Wrappers

### Error Handling Pattern

```c
static void die_ssl(const char *msg)
{
    fprintf(stderr, "[crypto] %s: ", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}
```

This is a **fatal error handler**.  Every OpenSSL call is checked, and on
failure, we print OpenSSL's error queue (which contains detailed error
messages about what went wrong internally) and terminate.

In production crypto code, you'd propagate errors up the call stack.  In
an educational tool, failing fast is clearer — there's no recovery from
"key generation failed."

The `static` keyword limits this function's visibility to `crypto.c`.
It's an implementation detail that no other file needs to call.

### `generate_keypair()` — OpenSSL EVP Key Generation

The EVP (EnVeloPe) API is OpenSSL's **high-level, algorithm-agnostic**
interface.  The pattern is:

```
1. Create a context for the algorithm     (EVP_PKEY_CTX_new_id)
2. Initialize the operation               (EVP_PKEY_keygen_init)
3. Perform the operation                   (EVP_PKEY_keygen)
4. Extract results                         (EVP_PKEY_get_raw_*)
5. Free everything                         (EVP_PKEY_CTX_free, EVP_PKEY_free)
```

This five-step pattern repeats throughout OpenSSL:  allocate → init → do → extract → free.  Every step can fail, so every step is checked.

### `compute_shared()` — ECDH Derivation

This function demonstrates a common C pattern: **importing raw bytes
into opaque library objects, performing a computation, and exporting
the result back to raw bytes**.

```c
EVP_PKEY *our_key  = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,
                                                    NULL, priv, 32);
EVP_PKEY *peer_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,
                                                   NULL, peer_pub, 32);
```

We can't do math directly on byte arrays.  OpenSSL needs its internal
`EVP_PKEY` representation.  We import, compute, export, and free.
This is the cost of using a library — but the benefit is not having to
implement Curve25519 scalar multiplication ourselves (which would be
hundreds of lines of delicate constant-time arithmetic).

### Memory Management

Notice the explicit `EVP_PKEY_CTX_free(ctx)` and `EVP_PKEY_free(pkey)`
calls.  C has no garbage collector.  Every allocation must have a
corresponding free.  In this code, we free in reverse order of
allocation (a common convention):

```c
EVP_PKEY_CTX_free(ctx);    // allocated last
EVP_PKEY_free(our_key);    // allocated second
EVP_PKEY_free(peer_key);   // allocated first
```

Forgetting any of these would be a **memory leak** — the process would
still work but would waste memory.  In a long-running server, this would
eventually exhaust available RAM.

---

## 3. `core/transcript.c` — Buffer Accumulation

### The Design

The transcript is intentionally low-tech:

```c
typedef struct {
    uint8_t  buf[2048];
    size_t   len;
} transcript_ctx_t;
```

A fixed 2048-byte buffer and a length counter.  Messages are appended
with `memcpy()`:

```c
void transcript_append(transcript_ctx_t *ctx,
                       const uint8_t *data, size_t len)
{
    if (ctx->len + len > sizeof(ctx->buf)) {
        fprintf(stderr, "overflow...\n");
        exit(1);
    }
    memcpy(ctx->buf + ctx->len, data, len);
    ctx->len += len;
}
```

### Why Not Use Streaming SHA-256?

An alternative design would feed each message directly into an
`EVP_MD_CTX` and never buffer the raw bytes.  We chose explicit
buffering because:

1. **Visibility**: during debugging, we can dump the entire buffer to
   see exactly what's being hashed.  A streaming hash is opaque.
2. **Simplicity**: one `sha256()` call at the end, rather than managing
   an incremental hash context across multiple function calls.
3. **Size**: our total handshake is 131 bytes (66 + 65).  A 2048-byte
   buffer is more than sufficient and trivially fits on the stack.

In a real implementation hashing multi-megabyte data, streaming would
be necessary.  Here, buffering is clearer.

### Overflow Check

```c
if (ctx->len + len > sizeof(ctx->buf)) {
    fprintf(stderr, "overflow...\n");
    exit(1);
}
```

This is a **bounds check** — the most important defensive pattern in C.
Without it, `memcpy` would write past the end of the buffer, corrupting
adjacent memory (**buffer overflow**).  Buffer overflows are the #1
source of security vulnerabilities in C code.

Our check is simple: if the new data doesn't fit, abort.  In production
code, you might return an error code and let the caller handle it.

---

## 4. `core/kdf.c` — Key Derivation

### `kdf_skeyseed()` — Nonce-Keyed HMAC

```c
uint8_t key[64];
memcpy(key,      ni, 32);
memcpy(key + 32, nr, 32);

hmac_sha256(skeyseed, key, 64, z, z_len);
```

This demonstrates **buffer concatenation** — a fundamental C operation.
We allocate a 64-byte buffer on the stack, copy the initiator nonce into
the first half and the responder nonce into the second half.

The pointer arithmetic `key + 32` means "the address 32 bytes past the
start of key."  This is how you work with sub-regions of byte arrays in C.

### `kdf_sk_auth()` — Label-Based Derivation

```c
const char *label = "auth";
hmac_sha256(sk_auth,
            skeyseed, 32,
            (const uint8_t *)label, strlen(label));
```

The cast `(const uint8_t *)label` is necessary because `label` is
`const char *` but `hmac_sha256` expects `const uint8_t *`.  In C,
`char` and `uint8_t` are different types even though they're both
1 byte.  The cast tells the compiler "I know what I'm doing, treat
these characters as raw bytes."

The string `"auth"` is **not null-terminated in the HMAC input** — we
pass `strlen("auth") = 4` as the length, so the null terminator is
excluded.  This is deliberate and consistent with how real protocols
use labels.

---

## 5. `core/auth.c` — The Security Pivot

### Secure Mode

```c
void auth_compute_secure(uint8_t tag[32],
                         const uint8_t sk_auth[32],
                         const uint8_t transcript_hash[32])
{
    hmac_sha256(tag, sk_auth, 32, transcript_hash, 32);
}
```

Three lines of code.  This is the **entire defense** against downgrade
attacks.  The security comes not from code complexity but from **what
data enters the HMAC**.

### Vulnerable Mode

```c
void auth_compute_vulnerable(uint8_t tag[32],
                             const uint8_t sk_auth[32],
                             uint8_t selected_algo)
{
    hmac_sha256(tag, sk_auth, 32, &selected_algo, 1);
}
```

Also three lines.  The only difference: `&selected_algo, 1` instead
of `transcript_hash, 32`.  One byte of input instead of 32.

The `&selected_algo` takes the address of a stack variable — we pass
a pointer to a single byte.  This is valid C; HMAC doesn't care how
the data is stored, it just needs a pointer and a length.

### Constant-Time Verification

```c
int auth_verify(const uint8_t expected[32],
                const uint8_t received[32])
{
    return CRYPTO_memcmp(expected, received, 32);
}
```

`CRYPTO_memcmp` is implemented in OpenSSL as approximately:

```c
int CRYPTO_memcmp(const void *a, const void *b, size_t n) {
    unsigned char result = 0;
    for (size_t i = 0; i < n; i++)
        result |= ((unsigned char *)a)[i] ^ ((unsigned char *)b)[i];
    return result;
}
```

The `|=` accumulates differences without branching.  The XOR produces
0 for matching bytes and non-zero for differing bytes.  The OR ensures
that any difference is preserved in the result.  The loop always runs
all `n` iterations regardless of when the first difference occurs.

---

## 6. `net/udp.c` — POSIX Socket Programming

### `udp_bind()` — Server Socket

```c
int fd = socket(AF_INET, SOCK_DGRAM, 0);
```

- `AF_INET` — IPv4 address family
- `SOCK_DGRAM` — datagram socket (UDP, not TCP)
- `0` — protocol (auto-select, which gives us UDP for SOCK_DGRAM)

```c
int opt = 1;
setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
```

`SO_REUSEADDR` allows binding to a port that's in the `TIME_WAIT` state
from a recently closed socket.  Without this, restarting the server
immediately after stopping it would fail with "Address already in use."

```c
struct sockaddr_in addr;
memset(&addr, 0, sizeof(addr));
addr.sin_family      = AF_INET;
addr.sin_addr.s_addr = htonl(INADDR_ANY);
addr.sin_port        = htons(port);
```

- `memset(&addr, 0, ...)` — zero the entire struct.  Uninitialized
  memory could contain garbage that causes unpredictable behavior.
- `htonl()` / `htons()` — convert host byte order to network byte order.
  x86 is little-endian; network protocols use big-endian.  These
  functions swap bytes on little-endian platforms and are no-ops on
  big-endian platforms.
- `INADDR_ANY` (`0.0.0.0`) — bind to all network interfaces.

```c
bind(fd, (struct sockaddr *)&addr, sizeof(addr));
```

The cast `(struct sockaddr *)&addr` is necessary because `bind()` takes
a generic `struct sockaddr *`, but we're passing a `struct sockaddr_in *`.
This is C's version of polymorphism — the `sin_family` field tells the
kernel which address type to interpret.

### `udp_send()` — Sending Datagrams

```c
ssize_t n = sendto(sockfd, buf, len, 0,
                   (struct sockaddr *)&dest, sizeof(dest));
```

`sendto()` sends data to a specific address without establishing a
connection.  Each call sends one datagram.  The return value is the
number of bytes sent, or -1 on error.

- `inet_pton(AF_INET, ip, &dest.sin_addr)` converts a dotted-quad
  string like `"127.0.0.1"` into a 32-bit network address.
  `pton` stands for "presentation to network."

### `udp_recv()` — Receiving Datagrams

```c
ssize_t n = recvfrom(sockfd, buf, maxlen, 0,
                     (struct sockaddr *)&src, &srclen);
```

`recvfrom()` blocks until a datagram arrives.  It fills `buf` with up
to `maxlen` bytes and fills `src` with the sender's address.

- `inet_ntop(AF_INET, &src.sin_addr, sender_ip, 16)` converts the
  binary address back to a human-readable string.  `ntop` stands for
  "network to presentation."

The `srclen` parameter is **both input and output** — you set it to
the size of the `src` struct before calling, and the kernel updates it
with the actual address size.  This in/out pattern is common in POSIX
APIs and is a source of bugs if forgotten.

---

## 7. `apps/client.c` — The Initiator State Machine

### Command-Line Argument Parsing

```c
const char *server_ip   = "127.0.0.1";
uint16_t    server_port = DEFAULT_PORT;

if (argc >= 2) server_ip   = argv[1];
if (argc >= 3) server_port = (uint16_t)atoi(argv[2]);
```

Simple positional argument parsing.  `atoi()` converts a string to an
integer.  The `(uint16_t)` cast truncates to 16 bits (port range 0–65535).

### Conditional Compilation

```c
#ifdef VULNERABLE
    auth_compute_vulnerable(auth.auth_tag, sk_auth, resp.selected_algo);
#else
    auth_compute_secure(auth.auth_tag, sk_auth, th);
#endif
```

`#ifdef VULNERABLE` checks whether `-DVULNERABLE` was passed to the
compiler.  The preprocessor includes one branch or the other **at
compile time** — the unused branch doesn't exist in the binary at all.

This produces two different binaries from the same source:
- `client` (secure) has only `auth_compute_secure` compiled in
- `client_vuln` (vulnerable) has only `auth_compute_vulnerable`

### Socket Lifecycle

```c
int fd = udp_socket();          // create
udp_send(fd, ...);              // use
ssize_t n = udp_recv(fd, ...);  // use
udp_send(fd, ...);              // use
close(fd);                      // release
return 0;
```

The `close(fd)` releases the file descriptor back to the OS.  Forgetting
this would leak file descriptors — and Unix has a per-process limit
(typically 1024).  The `return 0` implicitly calls `exit(0)`, which would
close all file descriptors anyway, but explicit cleanup is good practice.

---

## 8. `apps/server.c` — The Responder State Machine

### Algorithm Selection

```c
uint8_t selected;
if (init.supported_algos & ALGO_HYBRID)
    selected = ALGO_HYBRID;
else
    selected = ALGO_CLASSICAL;
```

This is a **preference-ordered selection**.  The server always picks the
strongest algorithm the client supports.  This mirrors real IKEv2
responder behavior — the responder policy decides the final choice.

### The Verification Decision

```c
if (auth_verify(expected, auth.auth_tag) == 0) {
    // SUCCESS
} else {
    // FAILURE
    close(fd);
    return 1;
}
```

`auth_verify` returns 0 on match (like `memcmp`).  On mismatch, the
server returns exit code 1.  This exit code is what the test script
checks:

```bash
wait $SERVER_PID
SERVER_EXIT=$?
if [ $SERVER_EXIT -ne 0 ]; then
    echo "✓ PASS — attack detected"
```

---

## 9. `mitm/proxy.c` — The Attack Tool

### Independence from `core/`

The proxy duplicates the `init_msg_t` struct definition:

```c
typedef struct __attribute__((packed)) {
    uint8_t version;
    uint8_t supported_algos;
    uint8_t pubkey[32];
    uint8_t nonce[32];
} init_msg_t;
```

This is intentional.  A real attacker doesn't have access to the
protocol library's header files.  They reverse-engineer the wire format
and build their tools independently.  The proxy only needs to know the
byte layout of the first message — it doesn't need crypto functions,
KDF functions, or transcript logic.

### The Type Punning Attack

```c
init_msg_t *init = (init_msg_t *)buf;
```

This casts the raw receive buffer to a struct pointer.  This is called
**type punning** — treating a block of memory as a different type.
Because the struct is packed and the fields are all `uint8_t`, this is
safe and portable.  It lets us access `init->supported_algos` directly
instead of computing byte offsets manually.

### The Single-Byte Modification

```c
init->supported_algos &= (uint8_t)~ALGO_HYBRID;
```

Breakdown:
1. `ALGO_HYBRID` = `0x02` = `00000010`
2. `~ALGO_HYBRID` = `11111101` (bitwise NOT — invert all bits)
3. `&=` — AND with the current value, effectively clearing bit 1

If `supported_algos` was `0x03` (`00000011`):
```
  00000011   (0x03: classical + hybrid)
& 11111101   (~0x02)
──────────
  00000001   (0x01: classical only)
```

The `(uint8_t)` cast avoids a compiler warning about narrowing an `int`
to `uint8_t` (the `~` operator promotes to `int` in C).

### Two-Directional Proxying

The proxy manages three sequential relay operations:

1. **Client → MITM → Server**: receive INIT, modify, forward
2. **Server → MITM → Client**: receive RESP, forward unmodified
3. **Client → MITM → Server**: receive AUTH, forward unmodified

It uses `struct sockaddr_in` to remember where the client is, so it can
send RESP back to the right address.  The proxy uses a **single socket**
for all communication — it distinguishes directions by which `sendto()`
address it uses.

---

## 10. `Makefile` — Build System

### Compilation Flags

```makefile
CFLAGS = -Wall -Wextra -O2 -I.
```

- `-Wall` — enable most compiler warnings
- `-Wextra` — enable even more warnings
- `-O2` — optimization level 2 (good performance without debug difficulty)
- `-I.` — add the project root to the include path so `#include "core/crypto.h"` works from any source file's directory

### Linking

```makefile
LDFLAGS = -lcrypto
```

`-lcrypto` links against OpenSSL's `libcrypto.so`.  This provides all
the EVP, HMAC, RAND, and CRYPTO_memcmp functions we use.  Note: we
do NOT link `-lssl` — we don't use any TLS functionality, only the
underlying cryptographic primitives.

### Multiple Targets from Same Source

```makefile
client: apps/client.c $(CORE_SRC) $(NET_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

client_vuln: apps/client.c $(CORE_SRC) $(NET_SRC)
	$(CC) $(CFLAGS) -DVULNERABLE -o $@ $^ $(LDFLAGS)
```

Same source files, different output binary, different preprocessor
define.  `$@` is the target name, `$^` is all prerequisites.  The
`-DVULNERABLE` flag is the only difference, producing a completely
different security behavior.

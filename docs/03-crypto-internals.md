# 03 — Cryptographic Internals

This document explains every cryptographic operation in the project:  what
algorithm is used, why it was chosen, how it maps to the OpenSSL API, and
how it relates to what real IKEv2 does.

---

## Primitives Used

| Primitive | Algorithm | Output Size | OpenSSL API | Purpose |
|-----------|-----------|-------------|-------------|---------|
| Key exchange | X25519 (Curve25519 ECDH) | 32 bytes | `EVP_PKEY_X25519` | Shared secret derivation |
| Hash | SHA-256 | 32 bytes | `EVP_sha256()` | Transcript hashing |
| MAC | HMAC-SHA256 | 32 bytes | `HMAC()` | Key derivation + AUTH tags |
| CSPRNG | OS random | variable | `RAND_bytes()` | Nonces, simulated PQC |

---

## 1. X25519 Key Exchange — The Foundation

### What It Is

X25519 is an **Elliptic Curve Diffie-Hellman** (ECDH) function defined over
Curve25519.  It allows two parties to each generate a key-pair, exchange
public keys, and independently compute the **same shared secret** without
ever transmitting it.

### The Mathematical Idea

Each party generates:
- A **private key**: 32 random bytes (clamped to a valid scalar)
- A **public key**: the private key multiplied by the curve's base point

The shared secret is computed as:
```
Z = X25519(my_private_key, peer_public_key)
```

The key property:  `X25519(priv_A, pub_B) == X25519(priv_B, pub_A)`.
Both sides arrive at the same 32-byte value `Z` without either side
revealing its private key.

### How It Works in Code (`core/crypto.c`)

#### Key Generation

```c
void generate_keypair(uint8_t pub[32], uint8_t priv[32])
```

Step by step:

1. `EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL)` — create a key generation
   context specifically for the X25519 algorithm.
2. `EVP_PKEY_keygen_init(ctx)` — initialize the context for key generation.
3. `EVP_PKEY_keygen(ctx, &pkey)` — generate the actual key-pair.  Internally,
   OpenSSL reads 32 bytes from the OS CSPRNG, applies the X25519 clamping
   (clear bits 0,1,2 and 255; set bit 254), and computes the public key.
4. `EVP_PKEY_get_raw_private_key(pkey, priv, &len)` — extract the 32-byte
   private scalar into our buffer.
5. `EVP_PKEY_get_raw_public_key(pkey, pub, &len)` — extract the 32-byte
   public point into our buffer.

The key objects are then freed.  We work with raw byte arrays throughout
the protocol — this is important because the bytes go directly into
transcript hashes and on-wire messages.

#### Shared Secret Computation

```c
void compute_shared(uint8_t shared[32],
                    const uint8_t priv[32],
                    const uint8_t peer_pub[32])
```

Step by step:

1. `EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32)` —
   import our raw private key bytes into an OpenSSL key object.
2. `EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32)` —
   import the peer's raw public key bytes.
3. `EVP_PKEY_derive_init(ctx)` — initialize a derivation context.
4. `EVP_PKEY_derive_set_peer(ctx, peer_key)` — set the peer's public key.
5. `EVP_PKEY_derive(ctx, shared, &len)` — compute the shared secret.

The result is 32 bytes of shared secret material that both sides will
compute identically.

### Connection to IKEv2

Real IKEv2 supports multiple DH groups:
- Group 14: 2048-bit MODP (classical, large)
- Group 19: 256-bit ECP (NIST P-256)
- Group 31: Curve25519 (X25519)

We use only Group 31 (X25519) because:
- It's the fastest
- Keys are always exactly 32 bytes (no variable-length encoding)
- It's the most modern and widely deployed
- RFC 8031 added it to IKEv2 specifically

---

## 2. SHA-256 — Hashing

### What It Is

SHA-256 is a cryptographic hash function that maps arbitrary-length input
to a fixed 256-bit (32-byte) digest.  It provides:

- **Preimage resistance**: given a hash, you can't find the input
- **Second-preimage resistance**: given an input, you can't find another
  input with the same hash
- **Collision resistance**: you can't find any two inputs with the same hash

### Where We Use It

1. **Transcript hashing** — `SHA-256(INIT_bytes || RESP_bytes)` produces
   a 32-byte fingerprint of the entire handshake.
2. **Simulated PQC** — `SHA-256(Z_classical)` produces a deterministic
   "post-quantum shared secret" for demonstration purposes.

### How It Works in Code

```c
void sha256(uint8_t out[32], const uint8_t *data, size_t len)
```

Uses OpenSSL's EVP digest API:

1. `EVP_MD_CTX_new()` — allocate a digest context.
2. `EVP_DigestInit_ex(ctx, EVP_sha256(), NULL)` — initialize for SHA-256.
3. `EVP_DigestUpdate(ctx, data, len)` — feed in the data.
4. `EVP_DigestFinal_ex(ctx, out, &dlen)` — finalize and output the hash.

### Connection to IKEv2

Real IKEv2 uses SHA-256 (or SHA-384/SHA-512) as the underlying hash for
its PRF (Pseudo-Random Function) and integrity algorithms.  The PRF in
IKEv2 is typically `PRF-HMAC-SHA-256`, which is exactly what we use.

---

## 3. HMAC-SHA256 — The Workhorse

### What It Is

HMAC (Hash-based Message Authentication Code) is a construction that turns
a hash function into a keyed MAC.  Given a key `K` and message `M`:

```
HMAC(K, M) = SHA-256( (K ⊕ opad) || SHA-256( (K ⊕ ipad) || M ) )
```

Where `opad` = 0x5c repeated, `ipad` = 0x36 repeated.

HMAC provides:
- **Authentication**: only someone with key `K` can produce a valid tag
- **Integrity**: any change to `M` changes the tag
- **Key derivation**: HMAC with different labels derives independent keys

### Where We Use It

HMAC-SHA256 is used in **three distinct roles** in this project:

#### Role 1: Key Derivation (SKEYSEED)

```
SKEYSEED = HMAC-SHA256(Ni || Nr,  Z)
              key                 data
```

The nonces are the key; the shared secret is the data.  This is
counterintuitive — normally the secret is the key.  But this matches
RFC 7296 §2.14 exactly:

> SKEYSEED = prf(Ni | Nr, g^ir)

The reason: in the PRF-based KDF, the "key" is the publicly-known nonces,
and the "data" is the secret DH output.  This is safe because HMAC's
security doesn't require the key to be secret — it only requires the key
to be unpredictable (which random nonces are).

#### Role 2: Key Expansion (SK_auth)

```
SK_auth = HMAC-SHA256(SKEYSEED,  "auth")
             key                  data
```

Now SKEYSEED is the key, and the string "auth" is the data.  This derives
a purpose-specific key.  If we needed an encryption key too, we'd compute:

```
SK_enc = HMAC-SHA256(SKEYSEED, "enc")
```

Each label produces an independent, unrelated key from the same seed.
Real IKEv2 uses the same approach but with a more complex PRF+ expansion.

#### Role 3: Authentication Tag (AUTH)

```
AUTH = HMAC-SHA256(SK_auth,  transcript_hash)    // secure mode
AUTH = HMAC-SHA256(SK_auth,  selected_algo)      // vulnerable mode
```

Here SK_auth is the key, and the thing being authenticated is the data.
This is the standard MAC usage:  prove you know the key and commit to
specific data.

### How It Works in Code

```c
void hmac_sha256(uint8_t out[32],
                 const uint8_t *key,  size_t keylen,
                 const uint8_t *data, size_t datalen)
```

Uses OpenSSL's `HMAC()` one-shot function — a single call that handles
the entire ipad/opad computation internally.

### Connection to IKEv2

Real IKEv2 defines its key schedule identically (RFC 7296 §2.14):

```
SKEYSEED = prf(Ni | Nr, g^ir)
{SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr} = prf+(SKEYSEED, ...)
```

We simplify `prf+` to a single HMAC call per derived key, which is
sufficient for our two keys.

---

## 4. CSPRNG — Random Number Generation

### What It Is

A Cryptographically Secure Pseudo-Random Number Generator provides bytes
that are computationally indistinguishable from true randomness.

### Where We Use It

1. **Nonce generation**: 32 bytes of random data per session, ensuring
   freshness.  Even if the same keys were reused (they aren't — we
   generate ephemeral keys), different nonces produce different SKEYSEED
   values.
2. **X25519 key generation**: OpenSSL internally uses RAND_bytes to
   generate the private scalar.

### How It Works in Code

```c
void random_bytes(uint8_t *buf, size_t len)
{
    if (RAND_bytes(buf, (int)len) != 1)
        die_ssl("RAND_bytes");
}
```

`RAND_bytes()` reads from the OS entropy source (`/dev/urandom` on Linux,
`getrandom()` syscall when available).  It is safe for cryptographic use.

---

## 5. The Key Schedule — Putting It All Together

The key schedule is the sequence of cryptographic operations that transforms
raw key exchange output into usable keys.

### Step-by-Step Walkthrough

```
                    Client                          Server
                    ──────                          ──────
Step 1:  Generate (priv_i, pub_i)        Generate (priv_r, pub_r)
         Generate nonce_i                Generate nonce_r

Step 2:  Exchange pub_i, pub_r via INIT/RESP messages

Step 3:  Z_classical = X25519(priv_i, pub_r)  =  X25519(priv_r, pub_i)
         ↑ Both sides compute the SAME value independently

Step 4:  (if hybrid selected)
         Z_pqc = SHA-256(Z_classical)     ← simulated KEM shared secret
         Z = Z_classical || Z_pqc         ← 64 bytes
         (else)
         Z = Z_classical                  ← 32 bytes

Step 5:  SKEYSEED = HMAC(Ni || Nr, Z)
                     ↑ key      ↑ data

Step 6:  SK_auth = HMAC(SKEYSEED, "auth")
```

### Why the Hybrid Simulation Works

In a real hybrid key exchange (e.g., X25519 + ML-KEM-768), the PQC component
would involve:
- The client generating a KEM key-pair and sending the public key
- The server encapsulating a shared secret using the client's public key
- The client decapsulating to recover the same shared secret

We simulate this by deriving the "PQC shared secret" deterministically from
the classical shared secret using `SHA-256(Z_classical)`.  This is
cryptographically meaningless for actual post-quantum security, but it
perfectly demonstrates the **key schedule structure**: how Z_classical and
Z_pqc are concatenated, and how a downgrade attack that removes the PQC
component changes the derived keys.

### Diagram of Key Material Flow

```
  nonce_i ─┐               ┌─ nonce_r
            │               │
            ▼               ▼
       ┌────────────────────────┐
       │     Ni || Nr           │ ← 64 bytes, used as HMAC key
       └───────────┬────────────┘
                   │
  priv_i ─┐       │       ┌─ pub_i
  pub_r  ─┤       │       ├─ priv_r
           ▼       │       ▼
     X25519(priv_i,│  X25519(priv_r,
            pub_r) │         pub_i)
           │       │       │
           ▼       │       ▼
     Z_classical ══╪══ Z_classical      (both sides get the same value)
           │       │       │
     ┌─────┴────┐  │  ┌────┴─────┐
     │ SHA-256  │  │  │ SHA-256  │     (hybrid only)
     │ (Z_cls)  │  │  │ (Z_cls)  │
     └────┬─────┘  │  └────┬─────┘
          │        │       │
     Z_cls||Z_pqc  │  Z_cls||Z_pqc
          │        │       │
          ▼        ▼       ▼
       ┌────────────────────────┐
       │  HMAC(Ni||Nr,  Z)      │ ← SKEYSEED
       └───────────┬────────────┘
                   │
                   ▼
       ┌────────────────────────┐
       │  HMAC(SKEYSEED, "auth")│ ← SK_auth
       └───────────┬────────────┘
                   │
                   ▼
       ┌────────────────────────┐
       │  HMAC(SK_auth, TH)     │ ← AUTH tag (secure mode)
       └────────────────────────┘
```

---

## 6. Transcript Hashing — The Defense Mechanism

### How It Works

The transcript is simply the **concatenation of raw bytes** of every
handshake message:

```c
transcript_append(&ctx, (uint8_t *)&init, sizeof(init));   // 66 bytes
transcript_append(&ctx, (uint8_t *)&resp, sizeof(resp));   // 65 bytes
```

Then:

```c
transcript_hash(&ctx, th);   // th = SHA-256(init_bytes || resp_bytes)
```

### Why Raw Bytes Matter

The transcript uses the **exact bytes that went on the wire**, not parsed
field values.  This is critical:

- If the client sent `supported_algos = 0x03` but the MITM changed it
  to `0x01`, the client's transcript contains `0x03` and the server's
  transcript contains `0x01`.
- `SHA-256(...0x03...) ≠ SHA-256(...0x01...)`.
- Therefore `AUTH_client ≠ AUTH_server`.
- The server rejects the handshake.

If we used parsed values instead of raw bytes, a clever encoding
manipulation might bypass the check.  Raw bytes leave no room for
ambiguity.

### Connection to TLS 1.3

This is the exact same approach used in TLS 1.3's transcript hash.
TLS 1.3 computes:

```
Transcript-Hash = SHA-256(ClientHello || ServerHello || ...)
```

And binds the Finished message to this hash.  This is why TLS 1.3 is
immune to downgrade attacks — the same principle we demonstrate here.

---

## 7. AUTH Verification — Constant-Time Comparison

### The Problem with `memcmp()`

Standard `memcmp()` returns as soon as it finds a differing byte.  This
means it takes longer to compare values that match in more leading bytes.
An attacker who can measure timing could use this to guess the expected
AUTH tag one byte at a time.

### The Solution

```c
int auth_verify(const uint8_t expected[32],
                const uint8_t received[32])
{
    return CRYPTO_memcmp(expected, received, 32);
}
```

OpenSSL's `CRYPTO_memcmp()` always examines all 32 bytes regardless of
where they differ.  It XORs each pair of bytes and accumulates the result,
only checking the accumulator at the end.  The execution time is constant
regardless of how many bytes match.

This is a standard defense against **timing side-channel attacks** and is
used in every production cryptographic protocol implementation.

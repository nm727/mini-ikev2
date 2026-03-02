# 02 — Protocol Specification

This document defines every byte on the wire, every message in the handshake,
and every state transition that both sides execute.

---

## Overview of the Three-Message Handshake

The Mini-IKE-TB handshake consists of exactly **three UDP datagrams**:

```
  Message 1:   Client  ────  INIT  ────►  Server      (66 bytes)
  Message 2:   Client  ◄────  RESP  ────  Server      (65 bytes)
  Message 3:   Client  ────  AUTH  ────►  Server      (32 bytes)
```

After these three messages, both sides share a derived key (`SK_auth`) and the
server has verified that the client's view of the handshake matches its own.

### Why three messages?

- **Message 1 (INIT)** establishes the client's identity in the key exchange:
  its public key, its nonce, and what algorithms it supports.
- **Message 2 (RESP)** establishes the server's side: its public key, its
  nonce, and which algorithm it selected.
- **Message 3 (AUTH)** proves to the server that the client derived the same
  key from the same handshake.  This is where downgrade detection happens.

In real IKEv2, there are four messages (two round trips).  We collapse the
second round trip because we only need unilateral authentication (client
proves to server), and we don't encrypt the AUTH exchange.

---

## Message 1: INIT (Client → Server)

### Purpose

The client announces:
1. What protocol version it speaks
2. What key exchange algorithms it supports
3. Its ephemeral public key for this session
4. A random nonce for key derivation freshness

### Wire Format

```
Offset   Size   Field              Description
──────   ────   ─────              ───────────
0        1      version            Protocol version (always 0x01)
1        1      supported_algos    Bitmask of supported algorithms
2        32     pubkey             X25519 ephemeral public key
34       32     nonce              Cryptographic random nonce
──────
Total: 66 bytes
```

### The `supported_algos` Bitmask

```
  Bit 0 (0x01):  ALGO_CLASSICAL  —  X25519-only key exchange
  Bit 1 (0x02):  ALGO_HYBRID     —  X25519 + simulated post-quantum KEM
```

A client that supports both sends `0x03` (both bits set).  A client that only
supports classical sends `0x01`.

**This single byte is the attack surface.**  A MITM that can flip bit 1 from
1 to 0 forces the server to believe the client only supports classical crypto.

### C Structure

```c
typedef struct __attribute__((packed)) {
    uint8_t  version;            // 1 byte
    uint8_t  supported_algos;    // 1 byte
    uint8_t  pubkey[32];         // 32 bytes
    uint8_t  nonce[32];          // 32 bytes
} init_msg_t;                    // Total: 66 bytes
```

The `__attribute__((packed))` is critical — it tells the compiler not to
insert any padding bytes between fields.  Without this, the struct might be
68 or 72 bytes depending on alignment, and the on-wire format would not match
what the other side expects.

### What Happens in the Code

In `apps/client.c`:

1. `generate_keypair(pub_i, priv_i)` — creates a fresh X25519 key-pair using
   OpenSSL.  The private key stays on the client; only the public key is sent.
2. `random_bytes(nonce_i, 32)` — fills 32 bytes from `/dev/urandom` via
   OpenSSL's `RAND_bytes()`.
3. The fields are copied into an `init_msg_t` struct.
4. `udp_send()` transmits the struct as raw bytes.

### Connection to IKEv2

In real IKEv2, this corresponds to the **IKE_SA_INIT request** (RFC 7296
§2.5).  The real message carries:

- **SA payload**: a list of cryptographic proposals (encryption algorithms,
  PRF algorithms, integrity algorithms, DH groups) — potentially hundreds
  of bytes.  We simplify this to a single bitmask byte.
- **KE payload**: the Diffie-Hellman public value.  We use X25519, so this
  is always 32 bytes.
- **Nonce payload**: 16–256 bytes of random data.  We fix it at 32 bytes.
- **SPI**: an 8-byte Security Parameter Index for multiplexing multiple
  IKE sessions.  We omit this because we only handle one session.

---

## Message 2: RESP (Server → Client)

### Purpose

The server announces:
1. Which algorithm it selected from the client's offer
2. Its own ephemeral public key
3. Its own random nonce

### Wire Format

```
Offset   Size   Field              Description
──────   ────   ─────              ───────────
0        1      selected_algo      The chosen algorithm (single value)
1        32     pubkey             X25519 ephemeral public key
33       32     nonce              Cryptographic random nonce
──────
Total: 65 bytes
```

### Algorithm Selection Logic

The server's decision is simple and deterministic:

```c
if (init.supported_algos & ALGO_HYBRID)
    selected = ALGO_HYBRID;       // prefer strongest
else
    selected = ALGO_CLASSICAL;    // fallback
```

This mirrors real IKEv2 behavior:  the responder picks the **strongest
mutually-supported algorithm**.  If the client offers hybrid, the server
picks hybrid.  If the client only offers classical, the server picks
classical.

**This is exactly the decision the MITM manipulates.**

### C Structure

```c
typedef struct __attribute__((packed)) {
    uint8_t  selected_algo;      // 1 byte
    uint8_t  pubkey[32];         // 32 bytes
    uint8_t  nonce[32];          // 32 bytes
} resp_msg_t;                    // Total: 65 bytes
```

### Connection to IKEv2

This corresponds to the **IKE_SA_INIT response**.  In real IKEv2, the
responder echoes back a single SA proposal (the selected transforms), its
own KE payload, and its nonce.

---

## Message 3: AUTH (Client → Server)

### Purpose

The client proves that it derived the same key material as the server,
and (in secure mode) that it saw the same handshake messages.

### Wire Format

```
Offset   Size   Field              Description
──────   ────   ─────              ───────────
0        32     auth_tag           HMAC-SHA256 authentication tag
──────
Total: 32 bytes
```

### How the AUTH Tag Is Computed

This is the **critical security difference** between secure and vulnerable mode:

#### Secure Mode (Transcript-Bound)

```
transcript_hash = SHA-256( raw_INIT_bytes || raw_RESP_bytes )
AUTH            = HMAC-SHA256( SK_auth, transcript_hash )
```

The AUTH tag covers the **exact bytes** of both handshake messages.  If a MITM
changed even a single bit in the INIT message (like flipping the algorithm
bitmask), the transcript hashes on client and server will differ, so the
AUTH tags will differ, and the server will reject the handshake.

#### Vulnerable Mode (Algo-Only)

```
AUTH = HMAC-SHA256( SK_auth, selected_algo )
```

The AUTH tag only covers the one-byte algorithm selector.  Both the client
and the server agree on the *selected* algorithm (the MITM didn't change the
RESP), so they compute the same AUTH tag — even though the MITM modified the
INIT.  The downgrade succeeds silently.

### C Structure

```c
typedef struct __attribute__((packed)) {
    uint8_t  auth_tag[32];       // 32 bytes
} auth_msg_t;                    // Total: 32 bytes
```

### Connection to IKEv2

This corresponds to the **IKE_AUTH request** (RFC 7296 §2.15).  In real
IKEv2, the AUTH payload contains a digital signature or MAC computed over
the first message and other identity data.  The critical parallel is that
real IKEv2 **does** include the initial message bytes in the AUTH
computation — our secure mode mimics this, and our vulnerable mode
deliberately breaks it.

---

## State Machines

### Client (Initiator) States

```
┌─────────┐
│  START  │
└────┬────┘
     │  generate_keypair(), random_bytes()
     ▼
┌───────────┐
│ SEND_INIT │  ──► serialize init_msg_t, udp_send()
└─────┬─────┘
      │  udp_recv() blocks until RESP arrives
      ▼
┌───────────┐
│ WAIT_RESP │  ──► deserialize resp_msg_t
└─────┬─────┘
      │  transcript_append(INIT), transcript_append(RESP)
      │  compute_shared(), kdf_skeyseed(), kdf_sk_auth()
      ▼
┌─────────────┐
│ DERIVE_KEYS │
└──────┬──────┘
       │  auth_compute_secure() or auth_compute_vulnerable()
       │  udp_send(auth)
       ▼
┌───────────┐
│ SEND_AUTH │
└─────┬─────┘
      │
      ▼
┌──────┐
│ DONE │
└──────┘
```

### Server (Responder) States

```
┌───────────┐
│ WAIT_INIT │  ──► udp_bind(), udp_recv() blocks
└─────┬─────┘
      │  deserialize init_msg_t
      │  generate_keypair(), random_bytes()
      │  select algorithm
      ▼
┌───────────┐
│ SEND_RESP │  ──► serialize resp_msg_t, udp_send()
└─────┬─────┘
      │  transcript_append(INIT), transcript_append(RESP)
      │  compute_shared(), kdf_skeyseed(), kdf_sk_auth()
      ▼
┌─────────────┐
│ DERIVE_KEYS │
└──────┬──────┘
       │  udp_recv() blocks until AUTH arrives
       ▼
┌───────────┐
│ WAIT_AUTH │
└─────┬─────┘
      │  auth_compute_secure/vulnerable() → expected tag
      │  auth_verify(expected, received)
      ▼
┌────────┐        ┌──────┐
│ VERIFY │───ok──►│ DONE │
│        │──fail─►│ ABORT│  (exit code 1)
└────────┘        └──────┘
```

### MITM Proxy States

The proxy is deliberately simple — it has no cryptographic state:

```
┌─────────────────┐
│ WAIT_INIT_FROM  │  ──► recvfrom(client)
│ CLIENT          │
└───────┬─────────┘
        │  modify supported_algos byte
        │  sendto(server)
        ▼
┌─────────────────┐
│ WAIT_RESP_FROM  │  ──► recvfrom(server)
│ SERVER          │      sendto(client)  [unmodified]
└───────┬─────────┘
        ▼
┌─────────────────┐
│ WAIT_AUTH_FROM  │  ──► recvfrom(client)
│ CLIENT          │      sendto(server)  [unmodified]
└───────┬─────────┘
        ▼
┌──────┐
│ DONE │
└──────┘
```

---

## Packet Size Summary

| Message | Struct | Bytes | Content |
|---------|--------|-------|---------|
| INIT | `init_msg_t` | 66 | 1 + 1 + 32 + 32 |
| RESP | `resp_msg_t` | 65 | 1 + 32 + 32 |
| AUTH | `auth_msg_t` | 32 | 32 |
| **Total handshake** | | **163** | Three UDP datagrams |

The entire handshake fits in 163 bytes.  Real IKEv2's `IKE_SA_INIT` exchange
alone is typically 400–600 bytes per message.

---

## What Is NOT in This Protocol

To keep the focus on negotiation integrity, we intentionally omit:

1. **Encryption of handshake messages** — real IKEv2 encrypts `IKE_AUTH`
   payloads with `SK_e`.  We send AUTH in the clear because we only need
   to demonstrate integrity, not confidentiality.
2. **Mutual authentication** — real IKEv2 has both sides send AUTH.  We
   only have the client authenticate to the server.
3. **SPIs and message IDs** — real IKEv2 uses these for multiplexing and
   retransmission.  We handle one session with no retransmits.
4. **Certificate handling** — real IKEv2 uses X.509 certificates or PSK.
   We use the derived HMAC key as an implicit shared secret.
5. **Child SA negotiation** — real IKEv2 establishes IPsec SAs for data
   traffic.  We stop after key agreement.
6. **NAT detection** — real IKEv2 includes NAT-D payloads.
7. **Dead peer detection** — real IKEv2 has keepalive mechanisms.

# 01 — Architecture & System Design

## What This Project Is

Mini-IKE-TB (Transcript Bound) is a simplified, educational implementation of
the **IKEv2** (Internet Key Exchange version 2) authenticated key exchange
protocol.  It is not a VPN, not an IPsec implementation, and carries no
application data.  Its sole purpose is to demonstrate **how two parties agree
on a shared cryptographic key over an untrusted network**, and how an attacker
can subvert that process when the design is weak.

The "TB" in the name refers to **transcript binding** — the specific defense
mechanism that prevents algorithm-downgrade attacks.

---

## High-Level Topology

```
┌──────────────┐         UDP          ┌──────────────┐
│              │ ──────────────────► │              │
│   Client     │                      │   Server     │
│  (Initiator) │ ◄────────────────── │  (Responder) │
│              │                      │              │
└──────────────┘                      └──────────────┘
       port: ephemeral                     port: 4500
```

When a MITM proxy is inserted:

```
┌──────────┐       UDP        ┌──────────┐       UDP       ┌──────────┐
│  Client  │ ──────────────► │   MITM   │ ─────────────► │  Server  │
│          │ ◄────────────── │  Proxy   │ ◄───────────── │          │
└──────────┘                  └──────────┘                 └──────────┘
                               port: 4501                   port: 4500
```

The client thinks it is talking directly to the server.  The MITM proxy
intercepts, modifies, and forwards packets in real time.  This is the
**classic man-in-the-middle position** that IKEv2 was designed to defeat.

---

## Why UDP?

Real IKEv2 runs over **UDP port 500** (or 4500 for NAT traversal).  We use UDP
because:

1. **IKEv2 itself uses UDP** — so our simulation is faithful to the real
   protocol's transport layer.
2. **Datagram boundaries** — each `sendto()` call produces exactly one
   `recvfrom()` on the other side.  No framing logic needed.  One message =
   one packet.
3. **Simplicity** — no connection setup, no TCP handshake, no stream parsing.
   This lets us focus on the cryptographic protocol, not the transport.
4. **MITM-friendly** — a proxy can simply receive a datagram, modify bytes,
   and forward it.  With TCP this would require maintaining two separate
   connections and splicing streams.

---

## Directory Structure

```
mini ikev2/
├── core/                  ← cryptographic and protocol logic
│   ├── protocol.h         ← shared constants, message struct definitions
│   ├── crypto.h / .c      ← X25519, SHA-256, HMAC-SHA256, CSPRNG wrappers
│   ├── transcript.h / .c  ← transcript accumulation and hashing
│   ├── kdf.h / .c         ← key derivation functions (SKEYSEED, SK_auth)
│   ├── auth.h / .c        ← AUTH tag computation (secure vs vulnerable)
│   └── messages.c         ← hex_dump utility for logging
│
├── net/                   ← networking layer
│   ├── udp.h / .c         ← POSIX UDP socket helpers
│
├── apps/                  ← application binaries
│   ├── client.c           ← initiator state machine
│   └── server.c           ← responder state machine
│
├── mitm/                  ← attack tooling
│   └── proxy.c            ← downgrade attack proxy
│
├── docs/                  ← this documentation
│
├── Makefile               ← build system
├── run_tests.sh           ← automated test runner
└── plan.md                ← original design plan
```

### Why this separation?

The project mirrors how real protocol implementations are structured:

| Layer | Directory | Responsibility |
|-------|-----------|----------------|
| **Crypto** | `core/` | Pure computation.  No network I/O.  No state machines.  Just takes bytes in, produces bytes out.  This makes it testable in isolation. |
| **Transport** | `net/` | Wraps POSIX socket calls.  Knows nothing about protocols or crypto.  Just sends and receives byte buffers. |
| **Application** | `apps/` | Ties crypto + transport together.  Contains the state machine that drives the handshake step by step. |
| **Attack** | `mitm/` | Standalone binary.  Intentionally has **no dependency on `core/`** — a real attacker doesn't have access to the protocol's internal libraries.  The proxy works purely by knowing the on-wire byte layout. |

This separation is not accidental.  It teaches the same design principle used
in production crypto libraries:  **crypto code should never touch the
network**, and **network code should never touch crypto**.

---

## Build Variants

The Makefile produces **five binaries** from the same source code, using
conditional compilation:

| Binary | Build Command | `-DVULNERABLE` | Behavior |
|--------|--------------|----------------|----------|
| `client` | `make client` | No | AUTH uses transcript hash |
| `server` | `make server` | No | AUTH verified against transcript hash |
| `client_vuln` | `make vulnerable` | Yes | AUTH uses only `selected_algo` byte |
| `server_vuln` | `make vulnerable` | Yes | AUTH verified against `selected_algo` byte |
| `mitm_proxy` | `make mitm` | N/A | Standalone proxy, no crypto dependency |

The key insight:  **the same codebase demonstrates both the vulnerability and
the fix**.  The only difference is what goes into the HMAC when computing the
AUTH tag.  This makes the security lesson visceral — it's literally a
one-line difference in what data gets authenticated.

---

## Data Flow (Complete Handshake)

```
 Client                                              Server
   │                                                    │
   │  1. Generate X25519 key-pair (pub_i, priv_i)       │
   │  2. Generate random nonce_i (32 bytes)             │
   │                                                    │
   │  ──── INIT {version, algos, pub_i, nonce_i} ────►  │
   │                                                    │
   │                    3. Receive INIT                  │
   │                    4. Generate key-pair (pub_r,     │
   │                       priv_r)                      │
   │                    5. Generate nonce_r              │
   │                    6. Select best algorithm         │
   │                                                    │
   │  ◄─── RESP {selected_algo, pub_r, nonce_r} ─────  │
   │                                                    │
   │  7. Both sides now have:                           │
   │     - Each other's public keys                     │
   │     - Each other's nonces                          │
   │     - The selected algorithm                       │
   │                                                    │
   │  8. Both sides independently compute:              │
   │     Z = X25519(priv_self, pub_peer)                │
   │     SKEYSEED = HMAC(Ni || Nr, Z)                   │
   │     SK_auth = HMAC(SKEYSEED, "auth")               │
   │                                                    │
   │  9. Client computes AUTH tag                       │
   │                                                    │
   │  ──── AUTH {auth_tag} ───────────────────────────►  │
   │                                                    │
   │                   10. Server recomputes AUTH tag    │
   │                   11. Compares received vs expected │
   │                   12. Accept or reject              │
```

This three-message pattern directly mirrors the structure of IKEv2's
`IKE_SA_INIT` + `IKE_AUTH` exchanges, compressed into the minimum number
of round trips needed to achieve mutual key agreement with unilateral
authentication.

---

## Relationship to Real IKEv2

| Aspect | Real IKEv2 (RFC 7296) | Mini-IKE-TB |
|--------|----------------------|-------------|
| Transport | UDP port 500/4500 | UDP (configurable port) |
| Messages | IKE_SA_INIT (2 msgs) + IKE_AUTH (2 msgs) = 4 | INIT + RESP + AUTH = 3 |
| Key exchange | DH groups (MODP, ECP, X25519) | X25519 only |
| Authentication | Certificates, PSK, EAP | HMAC-based (implicit PSK via shared key derivation) |
| Negotiation | Full SA payload with transforms | Single bitmask byte |
| Encryption | All IKE_AUTH messages encrypted | No encryption (AUTH sent in clear) |
| SPI | 8-byte Security Parameter Index | None |
| Retransmission | Built-in retransmit timers | None |

The simplifications are intentional — they strip away everything that is not
directly relevant to the **negotiation integrity** problem, leaving a clean
demonstration of transcript binding.

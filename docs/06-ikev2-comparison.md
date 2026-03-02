# 06 — IKEv2 Comparison: What We Took and What We Simplified

This document maps every design decision in Mini-IKE-TB back to its
origin in the real IKEv2 protocol (RFC 7296), explains what was
preserved, what was simplified, and why.

---

## 1. Exchange Structure

### Real IKEv2

IKEv2 uses two exchange pairs (four messages total):

```
Initiator                                   Responder
─────────                                   ─────────

IKE_SA_INIT:
    HDR, SAi1, KEi, Ni           ──────►
                                 ◄──────    HDR, SAr1, KEr, Nr, [CERTREQ]

IKE_AUTH:
    HDR, SK{IDi, [CERT], [CERTREQ],
            [IDr], AUTH, SAi2,
            TSi, TSr}            ──────►
                                 ◄──────    HDR, SK{IDr, [CERT], AUTH,
                                                   SAr2, TSi, TSr}
```

The `IKE_AUTH` messages are **encrypted** under keys derived from
`IKE_SA_INIT`.

### Mini-IKE-TB

```
Initiator                                   Responder
─────────                                   ─────────

    INIT{version, algos, pub, nonce}  ──────►

                                      ◄──────  RESP{algo, pub, nonce}

    AUTH{hmac_tag}                     ──────►
```

### What We Preserved

| IKEv2 Concept | Mini-IKE-TB Equivalent |
|---------------|----------------------|
| `IKE_SA_INIT` request | `INIT` message |
| `IKE_SA_INIT` response | `RESP` message |
| `IKE_AUTH` request AUTH payload | `AUTH` message |
| DH key exchange in `IKE_SA_INIT` | X25519 key exchange in `INIT`/`RESP` |
| Nonce payloads | 32-byte nonces in `INIT`/`RESP` |
| SA negotiation | `supported_algos` bitmask |

### What We Simplified

| IKEv2 Feature | What We Did | Why |
|---------------|-------------|-----|
| `IKE_AUTH` response (4th message) | Omitted | We only need unilateral auth to demonstrate the downgrade |
| `IKE_AUTH` encryption | Omitted | Encryption doesn't affect negotiation integrity demonstration |
| SA payload (variable-length proposals) | 1-byte bitmask | Minimum needed to show negotiation manipulation |
| SPI (Security Parameter Index) | Omitted | No multiplexing needed |
| Message ID and retransmission | Omitted | Reliability isn't the focus |
| Identity payloads (IDi, IDr) | Omitted | We authenticate implicitly via shared DH secret |
| Certificate handling | Omitted | Would add complexity without illuminating the downgrade problem |
| Child SA (IPsec SA) creation | Omitted | We stop at key agreement |
| Traffic Selectors (TSi, TSr) | Omitted | No data traffic |
| Configuration payloads | Omitted | No IP assignment needed |

---

## 2. SA Negotiation

### Real IKEv2 (RFC 7296 §3.3)

The SA payload is a nested structure:

```
SA Payload
├── Proposal 1
│   ├── Transform: ENCR_AES_CBC_256
│   ├── Transform: PRF_HMAC_SHA2_256
│   ├── Transform: AUTH_HMAC_SHA2_256_128
│   └── Transform: DH_GROUP_31 (X25519)
├── Proposal 2
│   ├── Transform: ENCR_AES_GCM_256
│   ├── Transform: PRF_HMAC_SHA2_384
│   ├── Transform: AUTH_NONE
│   └── Transform: DH_GROUP_19 (P-256)
└── ...
```

Each proposal contains multiple transforms (one per algorithm type).
The responder selects one complete proposal.

### Mini-IKE-TB

```c
uint8_t supported_algos;   // bitmask: 0x01 = classical, 0x02 = hybrid
```

One byte.  One bit per option.  The server picks the highest-priority
bit that's set.

### Why This Is Sufficient

The downgrade attack doesn't care about the complexity of the negotiation
format.  It only cares that:

1. The initiator sends a **set of options** (our bitmask)
2. The responder picks **one option** (our `selected_algo`)
3. A MITM can **remove options** from the set before the responder sees it

Whether the "set of options" is expressed as a multi-kilobyte ASN.1
structure or a single bitmask byte, the attack pattern is identical.
Our simplification makes the attack mechanism visible in a single bit
flip.

---

## 3. Key Exchange

### Real IKEv2

The KE (Key Exchange) payload carries the DH public value.  Different
DH groups have different sizes:

| Group | Algorithm | Key Size |
|-------|-----------|----------|
| 14 | 2048-bit MODP | 256 bytes |
| 19 | P-256 (ECP) | 64 bytes |
| 20 | P-384 (ECP) | 96 bytes |
| 31 | X25519 | 32 bytes |
| 32 | X448 | 56 bytes |

The DH group is part of the SA negotiation — both sides must agree on
which group to use.

### Mini-IKE-TB

We hardcode X25519 (Group 31).  There is no DH group negotiation because
the key exchange algorithm is fixed.  What we negotiate is the **key
schedule structure** — whether to use X25519 alone (classical) or
X25519 + simulated PQC (hybrid).

### Connection

In real IKEv2's post-quantum extensions (draft-ietf-ipsecme-ikev2-multiple-ke),
the negotiation would include additional KEM algorithms alongside the
classical DH group.  A downgrade attack there would strip the KEM
transforms, forcing classical-only — exactly what our MITM does to the
`ALGO_HYBRID` bit.

---

## 4. Key Derivation

### Real IKEv2 (RFC 7296 §2.14)

```
SKEYSEED = prf(Ni | Nr, g^ir)

{SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr}
    = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)
```

Where `prf+` is an iterative PRF expansion:

```
T1 = prf(K, S | 0x01)
T2 = prf(K, T1 | S | 0x02)
T3 = prf(K, T2 | S | 0x03)
...
output = T1 | T2 | T3 | ...
```

This produces as many bytes as needed by concatenating PRF outputs.

Seven keys are derived:
- `SK_d`: key for deriving Child SA keys
- `SK_ai`, `SK_ar`: integrity keys (initiator, responder)
- `SK_ei`, `SK_er`: encryption keys (initiator, responder)
- `SK_pi`, `SK_pr`: authentication keys (initiator, responder)

### Mini-IKE-TB

```
SKEYSEED = HMAC(Ni || Nr, Z)
SK_auth  = HMAC(SKEYSEED, "auth")
```

Two keys total.  No `prf+` expansion (we only need 32 bytes per key,
and one HMAC output is exactly 32 bytes).

### What We Preserved

- **SKEYSEED computation is structurally identical**: nonces as key,
  DH output as data.
- **Derived keys use the same pattern**: HMAC of SKEYSEED with a label.
- **The key schedule depends on the shared secret Z**: if Z changes
  (because the algorithm changes), all derived keys change.

### What We Simplified

- **No prf+ expansion**: we only need one key, so one HMAC call suffices.
- **No directional keys**: real IKEv2 derives separate keys for initiator
  and responder.  We use one shared key.
- **No SPIs in derivation input**: we omit SPIs entirely.

---

## 5. Authentication

### Real IKEv2 (RFC 7296 §2.15)

The AUTH payload contains:

```
AUTH = prf(prf(Shared Secret, "Key Pad for IKEv2"),
           <InitiatorSignedOctets>)
```

Where `<InitiatorSignedOctets>` includes:
- The bytes of the first IKE_SA_INIT message
- The responder nonce
- `prf(SK_pi, IDi)` — a MAC over the initiator's identity

The critical point: **the first message's bytes are included**.  This is
IKEv2's version of transcript binding — it ensures that any modification
to `IKE_SA_INIT` by a MITM will cause AUTH verification to fail.

### Mini-IKE-TB (Secure Mode)

```
TH   = SHA-256(raw_INIT_bytes || raw_RESP_bytes)
AUTH = HMAC(SK_auth, TH)
```

We hash **both** handshake messages (not just the first), which is
slightly stronger than IKEv2's approach (which only includes the
initiator's first message).  This is closer to TLS 1.3's design, which
hashes the full transcript.

### Mini-IKE-TB (Vulnerable Mode)

```
AUTH = HMAC(SK_auth, selected_algo)
```

This deliberately breaks the binding — it's as if IKEv2 computed AUTH
without including the `IKE_SA_INIT` message bytes.  The result is the
negotiation is not authenticated, and downgrade becomes possible.

### The Exact Parallel to IKEv2's Vulnerability Window

Real IKEv2 is mostly safe against downgrade attacks because it includes
`IKE_SA_INIT` bytes in the AUTH computation.  However, the IETF has
identified scenarios where this is insufficient:

1. **Algorithm negotiation in IKE_AUTH**: some transforms negotiated
   in `IKE_AUTH` (Phase 2 / Child SA) are **not** covered by the
   `IKE_SA_INIT` transcript, potentially allowing targeted downgrades.

2. **Post-quantum extensions**: when additional key exchanges happen in
   `CREATE_CHILD_SA` messages, they're outside the original transcript
   binding window.

Our project demonstrates why this binding must be **complete** — any
gap in what's covered is a potential attack surface.

---

## 6. Hybrid Key Exchange

### Real Post-Quantum IKEv2

The IETF approach (draft-ietf-ipsecme-ikev2-multiple-ke) extends IKEv2
to perform **multiple key exchanges** in sequence:

```
Round 1:  IKE_SA_INIT
    Classical DH (e.g., X25519)

Round 2:  CREATE_CHILD_SA (Additional Key Exchange 1)
    PQC KEM (e.g., ML-KEM-768)

Round 3:  CREATE_CHILD_SA (Additional Key Exchange 2)  [optional]
    Another KEM or DH group

Final shared secret = combination of all key exchange outputs
```

### Mini-IKE-TB

```c
if (selected & ALGO_HYBRID) {
    Z_pqc = SHA256(Z_classical);         // simulated KEM
    Z = Z_classical || Z_pqc;            // concatenation
} else {
    Z = Z_classical;                      // classical only
}
```

### What We Preserved

- **Concatenation structure**: the final shared secret `Z` is the
  concatenation of classical and PQC components, exactly as specified
  in the IETF draft.
- **Algorithm negotiation**: the choice between classical-only and hybrid
  is negotiated, and this negotiation is the attack surface.
- **Key schedule impact**: the length and content of `Z` changes based
  on the algorithm selection, which propagates through SKEYSEED to
  all derived keys.

### What We Simplified

- **No real KEM**: we simulate the PQC component with `SHA-256(Z_classical)`.
  This is deterministic and both sides can compute it without additional
  message exchange.  A real KEM (ML-KEM) would require the client to
  send a KEM public key and the server to send an encapsulation.
- **No additional round trips**: real hybrid IKEv2 requires extra
  `CREATE_CHILD_SA` exchanges.  We fold everything into the initial
  three messages.

---

## 7. Summary Table: Concept Mapping

| RFC 7296 Concept | Section | Mini-IKE-TB Implementation | File |
|------------------|---------|---------------------------|------|
| IKE Header (HDR) | §3.1 | `version` field in INIT | `protocol.h` |
| SA Payload | §3.3 | `supported_algos` bitmask | `protocol.h` |
| KE Payload | §3.4 | `pubkey[32]` in INIT/RESP | `protocol.h` |
| Nonce Payload | §3.9 | `nonce[32]` in INIT/RESP | `protocol.h` |
| AUTH Payload | §3.8 | `auth_tag[32]` in AUTH | `protocol.h` |
| SKEYSEED computation | §2.14 | `kdf_skeyseed()` | `kdf.c` |
| prf+ key expansion | §2.14 | `kdf_sk_auth()` (simplified) | `kdf.c` |
| InitiatorSignedOctets | §2.15 | Transcript hash (secure mode) | `transcript.c` |
| AUTH computation | §2.15 | `auth_compute_secure()` | `auth.c` |
| Responder SA selection | §2.7 | Algorithm preference logic | `server.c` |
| DH shared secret | §2.14 | `compute_shared()` | `crypto.c` |
| NAT-T (port 4500) | RFC 3948 | Default port 4500 | `protocol.h` |

---

## 8. What We Learn from the Comparison

### IKEv2 Got Transcript Binding (Mostly) Right

IKEv2 includes the `IKE_SA_INIT` message bytes in the AUTH computation.
This means a MITM that modifies the SA negotiation in `IKE_SA_INIT` will
be detected when AUTH is verified.  Our secure mode demonstrates this
same principle.

### IKEv2's Gap Is in Multi-Phase Negotiation

The challenge with post-quantum IKEv2 is that additional key exchanges
happen **after** `IKE_SA_INIT`, in `CREATE_CHILD_SA` messages.  The
original transcript binding doesn't cover these later exchanges.  New
binding mechanisms are needed, and this is an active area of IETF work.

### TLS 1.3 Did It Better

TLS 1.3 maintains a running transcript hash of **every** handshake
message and binds the `Finished` message to the complete hash.  There
are no gaps, no uncovered phases.  Our secure mode follows the TLS 1.3
approach rather than IKEv2's more limited binding.

### The Lesson

The fundamental takeaway:

> **Any negotiated parameter that is not cryptographically bound to
> the authentication step can be silently downgraded by a MITM.**

This is true regardless of protocol complexity.  Our 163-byte handshake
demonstrates the exact same vulnerability class as a full IKEv2
implementation with thousands of bytes of SA payloads.  The fix is
also the same:  hash everything, authenticate the hash.

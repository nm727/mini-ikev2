# 04 — The Downgrade Attack & Transcript-Binding Defense

This document explains the **threat model**, the **attack mechanics**, why
the vulnerable version fails, and how transcript binding defeats the attack.
This is the core security contribution of the project.

---

## 1. Threat Model

### Who Is the Attacker?

A **man-in-the-middle (MITM)** positioned on the network path between
client and server.  Concretely, this means the attacker can:

| Capability | Description |
|------------|-------------|
| **Intercept** | Read every packet between client and server |
| **Modify** | Change any byte in any packet before forwarding |
| **Drop** | Silently discard packets |
| **Inject** | Send fabricated packets to either side |
| **Reorder** | Deliver packets in a different order |

### What the Attacker CANNOT Do

| Limitation | Reason |
|------------|--------|
| Break X25519 | ECDLP is computationally infeasible (classical) |
| Break SHA-256 | Preimage/collision resistance holds |
| Break HMAC-SHA256 | Cannot forge MACs without knowing the key |
| Recover private keys | Never transmitted over the network |

### Attacker's Goal

Force both peers to use **classical-only key exchange** even though both
support **hybrid** (classical + post-quantum).

**Why would an attacker want this?**

In a real-world scenario with actual PQC support:
- Hybrid mode protects against both classical and quantum computers
- Classical-only mode is vulnerable to a future quantum computer
- An attacker who records the classical-only session today can decrypt
  it later when quantum computers exist ("harvest now, decrypt later")

The downgrade attack is not about breaking the session *now* — it's about
ensuring the session *can be broken later*.

---

## 2. The Vulnerable Handshake (Step by Step)

### What the Client Thinks Is Happening

```
Client                                           Server
  │                                                │
  │  INIT { algos=0x03 (classical+hybrid),         │
  │         pub_i, nonce_i }                       │
  │  ─────────────────────────────────────────►    │
  │                                                │
  │  RESP { selected=0x01 (classical),             │
  │         pub_r, nonce_r }                       │
  │  ◄─────────────────────────────────────────    │
  │                                                │
  │  "Hmm, server chose classical.  That's fine,   │
  │   I support classical too."                    │
  │                                                │
  │  AUTH { HMAC(SK_auth, 0x01) }                  │
  │  ─────────────────────────────────────────►    │
```

The client offered hybrid, the server selected classical, and the client
goes along with it.  No alarm is raised.

### What Actually Happened (With MITM)

```
Client                    MITM                     Server
  │                        │                         │
  │  INIT { algos=0x03 }   │                         │
  │  ─────────────────►    │                         │
  │                        │  INIT { algos=0x01 }    │   ← MODIFIED!
  │                        │  ─────────────────►     │
  │                        │                         │
  │                        │  RESP { selected=0x01 } │
  │                        │  ◄─────────────────     │
  │  RESP { selected=0x01 }│                         │
  │  ◄─────────────────    │                         │
  │                        │                         │
  │  AUTH { tag }          │                         │
  │  ─────────────────►    │                         │
  │                        │  AUTH { tag }            │
  │                        │  ─────────────────►     │
  │                        │                         │
  │                        │                    ✓ ACCEPTED!
```

### The Modification

The MITM changes exactly **one bit** in the INIT message:

```
Before (byte offset 1):   supported_algos = 0x03  (binary: 00000011)
After  (byte offset 1):   supported_algos = 0x01  (binary: 00000001)
```

The code in `mitm/proxy.c`:

```c
init->supported_algos &= (uint8_t)~ALGO_HYBRID;
```

This clears bit 1 (the hybrid flag), leaving bit 0 (classical) set.

### Why the Vulnerable AUTH Check Passes

In vulnerable mode, the AUTH tag is computed as:

```
AUTH = HMAC(SK_auth, selected_algo)
```

Let's trace what each side computes:

**Client's computation:**
- Sees `selected_algo = 0x01` in the RESP (unmodified by MITM)
- Computes `AUTH = HMAC(SK_auth_client, 0x01)`

**Server's computation:**
- Selected `0x01` because the (modified) INIT only offered classical
- Computes `expected = HMAC(SK_auth_server, 0x01)`

**The critical question:** do `SK_auth_client` and `SK_auth_server` match?

**Yes, they do!** Here's why:
- Both sides compute `Z_classical = X25519(priv_self, pub_peer)`
- Since both selected classical, `Z = Z_classical` (32 bytes)
- `SKEYSEED = HMAC(Ni || Nr, Z)` — same inputs on both sides
- `SK_auth = HMAC(SKEYSEED, "auth")` — same on both sides

The keys match, the AUTH data matches (`0x01` on both sides), so the
AUTH tags match.  **The attack succeeds silently.**

### The Root Cause

The AUTH tag in vulnerable mode only authenticates the **outcome** of
negotiation (`selected_algo`), not the **input** (what the client actually
offered).  The MITM changed the input, but the output happens to be
consistent because the server made a valid selection based on the
(tampered) input.

---

## 3. The Secure Handshake (Step by Step)

### Same MITM Scenario, Different AUTH

```
Client                    MITM                     Server
  │                        │                         │
  │  INIT { algos=0x03 }   │                         │
  │  ─────────────────►    │                         │
  │                        │  INIT { algos=0x01 }    │   ← MODIFIED!
  │                        │  ─────────────────►     │
  │                        │                         │
  │                        │  RESP { selected=0x01 } │
  │                        │  ◄─────────────────     │
  │  RESP { selected=0x01 }│                         │
  │  ◄─────────────────    │                         │
  │                        │                         │
  │  AUTH { tag }          │                         │
  │  ─────────────────►    │                         │
  │                        │  AUTH { tag }            │
  │                        │  ─────────────────►     │
  │                        │                         │
  │                        │                    ✗ REJECTED!
```

### Why the Secure AUTH Check Fails

In secure mode, the AUTH tag is computed as:

```
AUTH = HMAC(SK_auth, transcript_hash)
```

Where:

```
transcript_hash = SHA-256(raw_INIT_bytes || raw_RESP_bytes)
```

**Client's transcript:**
```
SHA-256( INIT{version=1, algos=0x03, pub_i, nonce_i} ||
         RESP{selected=0x01, pub_r, nonce_r} )
                       ^^^^
                    original 0x03
```

**Server's transcript:**
```
SHA-256( INIT{version=1, algos=0x01, pub_i, nonce_i} ||
         RESP{selected=0x01, pub_r, nonce_r} )
                       ^^^^
                   modified 0x01
```

The INIT bytes differ (byte offset 1: `0x03` vs `0x01`), so:

```
transcript_hash_client ≠ transcript_hash_server
```

Therefore:

```
AUTH_client = HMAC(SK_auth, TH_client) ≠ HMAC(SK_auth, TH_server) = AUTH_expected
```

The server computes a different expected AUTH tag than what the client sent.
`CRYPTO_memcmp()` returns non-zero.  The server prints:

```
╔═══════════════════════════════════════════════════╗
║  ✗  AUTH FAILED — Possible downgrade attack!      ║
╚═══════════════════════════════════════════════════╝
```

And exits with code 1.

### Why the MITM Cannot Fix the AUTH Tag

The MITM sees the AUTH message pass through, but:

1. **The MITM doesn't know SK_auth** — it's derived from the X25519 shared
   secret, which the MITM can't compute (it doesn't have either private
   key).
2. **The MITM can't recompute the client's transcript hash** — well, it
   actually can (it saw both messages), but it can't HMAC it with SK_auth
   because it doesn't have SK_auth.
3. **The MITM can't compute the server's expected AUTH** — same reason.

The MITM is stuck.  It can't forge a valid AUTH tag for the tampered
transcript.  Forwarding the client's authentic AUTH tag won't work because
it authenticates a different transcript than what the server expects.

---

## 4. Visual Comparison: What Gets Authenticated

### Vulnerable Mode — Narrow Binding

```
                INIT                     RESP                AUTH
         ┌─────────────────┐    ┌──────────────────┐    ┌──────────┐
         │ version         │    │ selected_algo ◄───┼────┼── AUTH   │
         │ supported_algos │    │ pubkey            │    │   binds  │
         │ pubkey          │    │ nonce             │    │   only   │
         │ nonce           │    │                   │    │   to     │
         └─────────────────┘    └──────────────────┘    │   this   │
                                                         └──────────┘
         ↑ NOT COVERED           ↑ partially covered
```

The AUTH tag only binds to `selected_algo` (1 byte).  The entire INIT
message and the rest of the RESP are not covered.  The MITM can change
anything in INIT without detection.

### Secure Mode — Full Binding

```
                INIT                     RESP                AUTH
         ┌─────────────────┐    ┌──────────────────┐    ┌──────────┐
         │ version     ◄───┼────┼──────────────◄───┼────┼── AUTH   │
         │ supported ◄─────┼────┼──────────────◄───┼────┼── binds  │
         │ pubkey     ◄────┼────┼──────────────◄───┼────┼── to     │
         │ nonce      ◄────┼────┼──────────────◄───┼────┼── ALL    │
         └─────────────────┘    │ selected ◄───────┼────┼── of     │
                                │ pubkey   ◄───────┼────┼── this   │
                                │ nonce    ◄───────┼────┼──        │
                                └──────────────────┘    └──────────┘
         ↑ FULLY COVERED         ↑ FULLY COVERED
```

The AUTH tag covers the SHA-256 hash of every byte of both messages.
Changing any bit anywhere in either message causes the transcript hashes
to diverge, causing AUTH verification to fail.

---

## 5. The Three Test Scenarios

### Test 1: No MITM — Secure Mode

```
Expected:  ✓ SUCCESS
Why:       No packet modification.  Both sides see the same INIT and RESP
           bytes.  Transcript hashes match.  AUTH tags match.
```

This test validates that the protocol works correctly under normal
conditions.

### Test 2: MITM — Vulnerable Mode

```
Expected:  ✓ SUCCESS (the attack succeeds)
Why:       MITM strips ALGO_HYBRID from INIT.  Server selects classical.
           AUTH only binds to selected_algo (0x01).  Both sides agree on
           0x01.  SK_auth values match (same DH output).  AUTH passes.
```

This test demonstrates that the vulnerability is real and exploitable.
The handshake completes successfully even though a MITM tampered with
the negotiation.  Neither side detects the attack.

### Test 3: MITM — Secure Mode

```
Expected:  ✗ FAILURE (the attack is detected)
Why:       MITM strips ALGO_HYBRID from INIT.  Server selects classical.
           But AUTH binds to SHA-256(INIT || RESP).  Client's INIT had
           algos=0x03, server's INIT had algos=0x01.  Transcript hashes
           differ.  AUTH verification fails.  Server rejects.
```

This test proves that transcript binding defeats the downgrade attack.

---

## 6. Why This Matters in the Real World

### The IETF IPsecME Working Group

The IETF (Internet Engineering Task Force) is actively working on adding
post-quantum cryptography to IKEv2 through its IPsecME working group.
The key challenge is exactly what this project demonstrates:

- IKEv2 needs to negotiate classical vs. hybrid algorithms
- If the negotiation isn't authenticated, a MITM can strip PQC
- The fix requires binding the negotiation to the authentication

Draft RFCs like `draft-ietf-ipsecme-ikev2-multiple-ke` address this by
extending IKEv2's key exchange to support multiple KEM operations.

### TLS 1.3's Solution

TLS 1.3 solved the downgrade problem by:
1. Including all handshake messages in a running transcript hash
2. Binding the Finished message to this hash
3. Adding sentinel values in the ServerHello random field to detect
   downgrade to TLS 1.2

Our secure mode is conceptually identical to approach #1 and #2.

### Historical Downgrade Attacks

| Attack | Year | Protocol | What Was Downgraded |
|--------|------|----------|---------------------|
| FREAK | 2015 | TLS | RSA key exchange → export-grade (512-bit) |
| Logjam | 2015 | TLS | DHE → export-grade (512-bit DH) |
| POODLE | 2014 | TLS | TLS 1.2 → SSL 3.0 |
| DROWN | 2016 | TLS | TLS → SSLv2 |

All of these exploited the same fundamental weakness: **negotiation was
not cryptographically bound to authentication**.  Our project demonstrates
this exact principle in a minimal, verifiable setting.

---

## 7. Why Can't the MITM Do More?

Common questions about the attack's limitations:

### "Can the MITM modify the RESP too?"

It could, but it doesn't help:
- If it changes `selected_algo` in the RESP, the client and server will
  compute different key schedules (different Z, different SKEYSEED)
- The MITM doesn't have the private keys, so it can't recompute the
  shared secret to adjust for its modifications
- The keys will diverge and AUTH will fail regardless of mode

The attack only works because the MITM modifies the INIT in a way that
**doesn't affect the key derivation** — it only affects the server's
algorithm selection decision, but the actual key exchange (X25519) uses
the same public keys either way.

### "Can the MITM perform a full key-in-the-middle attack?"

Not with ephemeral X25519:
- The MITM would need to generate its own key-pairs, negotiate separately
  with each side, and bridge the two sessions
- This would require the MITM to know the shared secrets on both sides
- The MITM could do this for classical DH, but then it would be
  detectable if there's any form of authentication (which there is — AUTH)

Our attack is more subtle: the MITM doesn't break the key exchange at all.
It merely influences which *algorithm* is used, preserving the integrity
of the key exchange itself.

### "What if the MITM replays old messages?"

Each session generates fresh ephemeral keys and fresh nonces.  A replayed
INIT from a previous session would have a different public key, producing
a different shared secret, and the AUTH tag wouldn't match.  Nonce
freshness prevents replay.

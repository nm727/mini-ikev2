# Mini-IKE-TB Documentation

## Minimal IKEv2-like Authenticated Key Exchange with Downgrade Protection

---

### Quick Start

```bash
# Build everything
make all          # secure client + server + mitm proxy
make vulnerable   # vulnerable client + server

# Run automated tests (all three scenarios)
./run_tests.sh

# Manual run — no MITM
./server 4500 &
./client 127.0.0.1 4500

# Manual run — with MITM downgrade attack (secure mode → detected)
./server 4500 &
./mitm_proxy 4501 127.0.0.1 4500 &
./client 127.0.0.1 4501
```

**Requirements:** GCC, OpenSSL development headers (`libssl-dev` /
`openssl-devel`).

---

### Documentation Index

| # | Document | What It Covers |
|---|----------|----------------|
| 01 | [Architecture & System Design](docs/01-architecture.md) | Project goals, topology diagrams, directory structure, build variants, data flow overview, relationship to real IKEv2 |
| 02 | [Protocol Specification](docs/02-protocol-specification.md) | Wire format of all three messages (byte-by-byte), state machines for client/server/proxy, packet sizes, what was omitted and why |
| 03 | [Cryptographic Internals](docs/03-crypto-internals.md) | X25519 key exchange, SHA-256 hashing, HMAC-SHA256 in three roles (KDF, key expansion, authentication), CSPRNG, complete key schedule walkthrough, transcript hashing mechanism, constant-time comparison |
| 04 | [The Downgrade Attack & Defense](docs/04-attack-and-defense.md) | Threat model, step-by-step attack in vulnerable mode, step-by-step defense in secure mode, visual comparison of what gets authenticated, the three test scenarios, real-world context (FREAK, Logjam, POODLE), FAQ on attack limitations |
| 05 | [Code Walkthrough](docs/05-code-walkthrough.md) | Line-by-line explanation of every module — packed structs, bitmask operations, OpenSSL EVP API patterns, buffer management, bounds checking, POSIX socket programming, byte-order conversion, conditional compilation, Makefile mechanics |
| 06 | [IKEv2 Comparison](docs/06-ikev2-comparison.md) | Side-by-side mapping of every Mini-IKE-TB concept to its RFC 7296 origin — SA negotiation, KE payloads, SKEYSEED, prf+, AUTH computation, hybrid extensions, what TLS 1.3 does differently |

---

### The One-Paragraph Summary

Both peers support classical and hybrid (post-quantum) key exchange.  A
man-in-the-middle modifies the client's INIT message to strip the hybrid
capability bit.  The server, seeing only classical support, selects
classical.  In **vulnerable mode**, the AUTH tag only covers the selected
algorithm byte — both sides agree on this byte, so the attack succeeds
silently.  In **secure mode**, the AUTH tag covers a SHA-256 hash of the
raw bytes of both handshake messages — the client's transcript contains
the original INIT (with hybrid), the server's contains the modified INIT
(without hybrid), so the hashes diverge and authentication fails.  This
is transcript binding, and it is the same mechanism that protects TLS 1.3
and (partially) IKEv2 against downgrade attacks.

---

### Test Results

| Test | Scenario | Expected | Proves |
|------|----------|----------|--------|
| 1 | No MITM, secure mode | ✓ Success | Protocol works correctly |
| 2 | MITM, vulnerable mode | ✓ Success (downgrade works) | Vulnerability is real |
| 3 | MITM, secure mode | ✗ Failure (attack detected) | Transcript binding works |

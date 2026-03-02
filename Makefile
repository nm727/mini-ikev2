# Mini-IKE-TB  —  Minimal IKEv2-like Authenticated Key Exchange
# ───────────────────────────────────────────────────────────────
# Targets:
#   make              build all (secure mode)
#   make vulnerable   build client + server in vulnerable mode
#   make mitm         build MITM proxy only
#   make clean        remove binaries and objects
#
# Dependencies: OpenSSL (libcrypto)

CC       = gcc
CFLAGS   = -Wall -Wextra -O2 -I.
LDFLAGS  = -lcrypto

# ── source lists ──────────────────────────────────────────────

CORE_SRC = core/crypto.c core/transcript.c core/kdf.c \
           core/messages.c core/auth.c
NET_SRC  = net/udp.c

# ── default: secure builds ───────────────────────────────────

.PHONY: all clean vulnerable mitm

all: client server mitm_proxy

client: apps/client.c $(CORE_SRC) $(NET_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

server: apps/server.c $(CORE_SRC) $(NET_SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

mitm_proxy: mitm/proxy.c
	$(CC) $(CFLAGS) -o $@ $^

# ── vulnerable mode (no transcript binding) ──────────────────

vulnerable: client_vuln server_vuln

client_vuln: apps/client.c $(CORE_SRC) $(NET_SRC)
	$(CC) $(CFLAGS) -DVULNERABLE -o $@ $^ $(LDFLAGS)

server_vuln: apps/server.c $(CORE_SRC) $(NET_SRC)
	$(CC) $(CFLAGS) -DVULNERABLE -o $@ $^ $(LDFLAGS)

# ── convenience alias ────────────────────────────────────────

mitm: mitm_proxy

# ── clean ────────────────────────────────────────────────────

clean:
	rm -f client server mitm_proxy client_vuln server_vuln

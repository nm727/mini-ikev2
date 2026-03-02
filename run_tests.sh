#!/usr/bin/env bash
#
# Mini-IKE-TB — Automated test runner
#
# Runs the three test scenarios from the plan:
#   Test 1:  No MITM, secure mode           → expect SUCCESS
#   Test 2:  MITM + vulnerable mode          → expect SUCCESS (downgrade works)
#   Test 3:  MITM + secure (transcript-bound)→ expect FAILURE (downgrade caught)
#
# Usage:  ./run_tests.sh

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

# Use different port ranges per test to avoid TIME_WAIT collisions
T1_SERVER=15500
T2_SERVER=15600
T2_MITM=15601
T3_SERVER=15700
T3_MITM=15701

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

pass=0
fail=0

cleanup() {
    jobs -p 2>/dev/null | xargs -r kill 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

wait_for_port() {
    local port=$1
    for _ in $(seq 1 30); do
        if ss -uln | grep -q ":${port} " 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    echo "  [!] Timed out waiting for port $port"
    return 1
}

# ─── Build everything ─────────────────────────────────────────────

echo -e "${CYAN}══════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  Building Mini-IKE-TB...${NC}"
echo -e "${CYAN}══════════════════════════════════════════════════════${NC}"
make clean && make all && make vulnerable
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# TEST 1:  Normal handshake (no MITM) — secure mode
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${YELLOW}  TEST 1: No MITM · Secure mode → expect SUCCESS${NC}"
echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

./server $T1_SERVER > /tmp/minikev2_test1_server.log 2>&1 &
SERVER_PID=$!
wait_for_port $T1_SERVER

./client 127.0.0.1 $T1_SERVER > /tmp/minikev2_test1_client.log 2>&1
CLIENT_EXIT=$?

wait $SERVER_PID 2>/dev/null
SERVER_EXIT=$?

if [ $CLIENT_EXIT -eq 0 ] && [ $SERVER_EXIT -eq 0 ]; then
    echo -e "  ${GREEN}✓ PASS${NC} — Handshake succeeded (as expected)"
    pass=$((pass + 1))
else
    echo -e "  ${RED}✗ FAIL${NC} — Expected success but got failure"
    echo "    Client exit=$CLIENT_EXIT  Server exit=$SERVER_EXIT"
    echo "    --- server log ---"
    cat /tmp/minikev2_test1_server.log
    fail=$((fail + 1))
fi
echo ""
sleep 0.5

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# TEST 2:  MITM + vulnerable mode → downgrade succeeds
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${YELLOW}  TEST 2: MITM · Vulnerable mode → expect SUCCESS (downgrade)${NC}"
echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

./server_vuln $T2_SERVER > /tmp/minikev2_test2_server.log 2>&1 &
SERVER_PID=$!
wait_for_port $T2_SERVER

./mitm_proxy $T2_MITM 127.0.0.1 $T2_SERVER > /tmp/minikev2_test2_mitm.log 2>&1 &
MITM_PID=$!
wait_for_port $T2_MITM

./client_vuln 127.0.0.1 $T2_MITM > /tmp/minikev2_test2_client.log 2>&1
CLIENT_EXIT=$?

wait $MITM_PID 2>/dev/null
wait $SERVER_PID 2>/dev/null
SERVER_EXIT=$?

if [ $CLIENT_EXIT -eq 0 ] && [ $SERVER_EXIT -eq 0 ]; then
    echo -e "  ${GREEN}✓ PASS${NC} — Downgrade attack succeeded (vulnerability confirmed)"
    pass=$((pass + 1))
else
    echo -e "  ${RED}✗ FAIL${NC} — Expected downgrade to succeed but handshake failed"
    echo "    Client exit=$CLIENT_EXIT  Server exit=$SERVER_EXIT"
    echo "    --- server log ---"
    cat /tmp/minikev2_test2_server.log
    echo "    --- mitm log ---"
    cat /tmp/minikev2_test2_mitm.log
    fail=$((fail + 1))
fi
echo ""
sleep 0.5

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# TEST 3:  MITM + secure mode → downgrade detected
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${YELLOW}  TEST 3: MITM · Secure mode → expect FAILURE (attack detected)${NC}"
echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

./server $T3_SERVER > /tmp/minikev2_test3_server.log 2>&1 &
SERVER_PID=$!
wait_for_port $T3_SERVER

./mitm_proxy $T3_MITM 127.0.0.1 $T3_SERVER > /tmp/minikev2_test3_mitm.log 2>&1 &
MITM_PID=$!
wait_for_port $T3_MITM

./client 127.0.0.1 $T3_MITM > /tmp/minikev2_test3_client.log 2>&1
CLIENT_EXIT=$?

wait $MITM_PID 2>/dev/null
wait $SERVER_PID 2>/dev/null
SERVER_EXIT=$?

if [ $SERVER_EXIT -ne 0 ]; then
    echo -e "  ${GREEN}✓ PASS${NC} — Downgrade attack detected and rejected!"
    pass=$((pass + 1))
else
    echo -e "  ${RED}✗ FAIL${NC} — Expected auth failure but handshake succeeded"
    echo "    Client exit=$CLIENT_EXIT  Server exit=$SERVER_EXIT"
    echo "    --- server log ---"
    cat /tmp/minikev2_test3_server.log
    fail=$((fail + 1))
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Summary
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

echo -e "${CYAN}══════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  RESULTS:  ${GREEN}${pass} passed${CYAN}  ${RED}${fail} failed${NC}"
echo -e "${CYAN}══════════════════════════════════════════════════════${NC}"

exit $fail

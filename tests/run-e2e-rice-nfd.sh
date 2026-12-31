#!/bin/bash
# RICE end-to-end test over NFD with the C++ implementation.
#
# Scenarios:
#   1. 4-way handshake via reflexive forwarding (I1/I2/D2/D1).
#   2. Thunk retrieval with a not-ready update before the result.
#   3. Result content matches the expected SHA-256 of the parameters.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# WORKSPACE: build tree with the patched NFD binaries.
ROOT="${WORKSPACE:-/Users/dku/Documents/ndn-reflexive}"
WORK=/tmp/ndn-rice
NFD_BIN="$ROOT/build-nfd/bin/nfd"
NFDC_BIN="$ROOT/build-nfd/bin/nfdc"
NFD_CONF="$REPO/tests/nfd-rice.conf"
CXX_SERVER="$REPO/ndn-cxx/build/bin/rice-server"
CXX_CLIENT="$REPO/ndn-cxx/build/bin/rice-client"
export DYLD_LIBRARY_PATH="$ROOT/install/lib"
export HOME="$WORK/home"
export NDN_CLIENT_TRANSPORT="unix://$WORK/nfd.sock"

mkdir -p "$WORK" "$HOME"

pkill -f "ndn-reflexive/build-nfd/bin/nfd" 2>/dev/null || true
pkill -f "ndn-cxx/build/bin/rice-" 2>/dev/null || true
rm -f "$WORK/nfd.sock" "$WORK/nfd-rice.log" "$WORK/rice-server.log" "$WORK/rice-client.log"
sleep 0.3

cleanup() {
  kill "$NFD_PID" "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT
NFD_PID=""
SERVER_PID=""

echo "== starting NFD =="
"$NFD_BIN" --config "$NFD_CONF" > "$WORK/nfd-rice.log" 2>&1 &
NFD_PID=$!
for i in $(seq 1 50); do
  [ -S "$WORK/nfd.sock" ] && break
  sleep 0.1
done
[ -S "$WORK/nfd.sock" ] || { echo "FAIL: nfd socket"; cat "$WORK/nfd-rice.log"; exit 1; }

echo "== starting C++ RICE server =="
"$CXX_SERVER" "unix://$WORK/nfd.sock" 800 > "$WORK/rice-server.log" 2>&1 &
SERVER_PID=$!
for i in $(seq 1 50); do
  grep -q "RICE-SERVER: registered" "$WORK/rice-server.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "RICE-SERVER: registered" "$WORK/rice-server.log" 2>/dev/null || {
  echo "FAIL: server did not start"; cat "$WORK/rice-server.log"; exit 1; }

echo "== running C++ RICE client =="
"$CXX_CLIENT" "unix://$WORK/nfd.sock" /rice/demo/compute \
  input=hello iterations=100 > "$WORK/rice-client.log" 2>&1
CLIENT_STATUS=$?

sleep 0.5
kill "$SERVER_PID" 2>/dev/null || true
kill "$NFD_PID" 2>/dev/null || true
sleep 0.3

echo "== client output =="
cat "$WORK/rice-client.log"
echo "== server output =="
cat "$WORK/rice-server.log"

PASS=1
check() {
  local what="$1" pattern="$2" file="$3"
  if grep -q "$pattern" "$file" 2>/dev/null; then
    echo "OK: $what"
  else
    echo "FAIL: $what (pattern: $pattern)"
    PASS=0
  fi
}

[ "$CLIENT_STATUS" -eq 0 ] || { echo "FAIL: client exit status $CLIENT_STATUS"; PASS=0; }

# expected sha256 over "input"+"hello"+"iterations"+"100"
EXPECTED=$(printf 'inputhelloiterations100' | shasum -a 256 | cut -d' ' -f1)

check "client completed the invocation"      "RESULT: sha256=$EXPECTED params=2" "$WORK/rice-client.log"
check "handshake completed"                  "received D1"                     "$WORK/rice-client.log"
check "thunk update observed (long-running compute)" "thunk not ready yet"      "$WORK/rice-client.log"
check "server saw I1 and D2"                 "received D2"                     "$WORK/rice-server.log"
check "forwarder created the template"       "reflexive-template-add"          "$WORK/nfd-rice.log"
check "I2 routed via the template"           "via-template"                    "$WORK/nfd-rice.log"
check "forwarder removed the template at D1" "reflexive-template-remove"       "$WORK/nfd-rice.log"

if [ "$PASS" -eq 1 ]; then
  echo "E2E-RICE-NFD: PASS"
  exit 0
else
  echo "E2E-RICE-NFD: FAIL"
  echo "== NFD log tail =="
  tail -40 "$WORK/nfd-rice.log"
  exit 1
fi

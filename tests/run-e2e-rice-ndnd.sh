#!/bin/bash
# RICE end-to-end test over ndnd with the Go implementation.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="${WORKSPACE:-/Users/dku/Documents/ndn-reflexive}"
NDND_ROOT="$ROOT/ndnd"
WORK=/tmp/ndn-rice
NDND_BIN="$ROOT/apps-go/ndnd"
GO_SERVER="$ROOT/apps-go/rice-server"
GO_CLIENT="$ROOT/apps-go/rice-client"
SOCK="$WORK/ndnd.sock"

mkdir -p "$WORK"
pkill -f "apps-go/ndnd" 2>/dev/null || true
pkill -f "apps-go/rice-" 2>/dev/null || true
rm -f "$SOCK" "$WORK/ndnd-rice.log" "$WORK/rice-go-server.log" "$WORK/rice-go-client.log"
sleep 0.3

cleanup() {
  kill "$NDND_PID" "$SERVER_PID" 2>/dev/null || true
  pkill -f "apps-go/rice-" 2>/dev/null || true
}
trap cleanup EXIT
NDND_PID=""
SERVER_PID=""

cat > "$WORK/ndnd-rice.json" <<EOF
{
  "core": {
    "log_level": "TRACE"
  },
  "faces": {
    "unix": {
      "socket_path": "$SOCK"
    },
    "udp": {
      "enabled_unicast": false,
      "enabled_multicast": false
    },
    "websocket": {
      "enabled": false
    }
  },
  "fw": {
    "threads": 2
  }
}
EOF

(cd "$NDND_ROOT" && go build -o "$NDND_BIN" ./cmd/ndnd)
(cd "$REPO/ndn-go" && go build -o "$GO_SERVER" ./cmd/rice-server)
(cd "$REPO/ndn-go" && go build -o "$GO_CLIENT" ./cmd/rice-client)

echo "== starting ndnd =="
"$NDND_BIN" fw run "$WORK/ndnd-rice.json" > "$WORK/ndnd-rice.log" 2>&1 &
NDND_PID=$!
for i in $(seq 1 50); do
  [ -S "$SOCK" ] && break
  sleep 0.1
done
[ -S "$SOCK" ] || { echo "FAIL: ndnd socket"; cat "$WORK/ndnd-rice.log"; exit 1; }

echo "== starting Go RICE server =="
"$GO_SERVER" "$SOCK" 800ms > "$WORK/rice-go-server.log" 2>&1 &
SERVER_PID=$!
for i in $(seq 1 50); do
  grep -q "RICE-SERVER-READY" "$WORK/rice-go-server.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "RICE-SERVER-READY" "$WORK/rice-go-server.log" 2>/dev/null || {
  echo "FAIL: server did not start"; cat "$WORK/rice-go-server.log"; exit 1; }

echo "== running Go RICE client =="
"$GO_CLIENT" "$SOCK" /rice/demo/compute input=hello iterations=100 > "$WORK/rice-go-client.log" 2>&1
CLIENT_STATUS=$?

sleep 0.5
kill "$SERVER_PID" 2>/dev/null || true
kill "$NDND_PID" 2>/dev/null || true
sleep 0.3

echo "== client output =="
cat "$WORK/rice-go-client.log"
echo "== server output =="
cat "$WORK/rice-go-server.log"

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

EXPECTED=$(printf 'inputhelloiterations100' | shasum -a 256 | cut -d' ' -f1)

check "client completed the invocation"      "RESULT: sha256=$EXPECTED params=2" "$WORK/rice-go-client.log"
check "handshake completed"                  "received D1"                     "$WORK/rice-go-client.log"
check "thunk update observed"                "thunk not ready yet"             "$WORK/rice-go-client.log"
check "server saw I1 and D2"                 "received D2"                     "$WORK/rice-go-server.log"
check "ndnd created the template"            "Reflexive template added"        "$WORK/ndnd-rice.log"
check "I2 routed via the template"           "Reflexive Interest via template" "$WORK/ndnd-rice.log"

if [ "$PASS" -eq 1 ]; then
  echo "E2E-RICE-NDND: PASS"
  exit 0
else
  echo "E2E-RICE-NDND: FAIL"
  echo "== ndnd log tail =="
  tail -40 "$WORK/ndnd-rice.log"
  exit 1
fi

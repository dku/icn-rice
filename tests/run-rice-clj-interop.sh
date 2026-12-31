#!/bin/bash
# RICE interop test for the icn-clj implementation (NDN-RICE/1), both
# directions through a patched NDNd forwarder:
#
#   Direction 1: icn-clj client -> NDNd -> Go server (cmd/rice-server)
#   Direction 2: Go client (cmd/rice-client) -> NDNd -> icn-clj server
#
# The Go apps are the reference implementation from this repository
# (ndn-go/cmd); the icn-clj apps run from ndn-clj/ with the icn-clj library
# (git dependency in ndn-clj/deps.edn). The NDNd forwarder must be a source
# checkout with the Reflexive Forwarding patches applied (the ndnd/ patches
# of dku/icn-reflexive-forwarding, or the ndnd tree of a prepared workspace).
#
# Each direction runs on its own NDNd instance (Unix socket + a dedicated UDP
# listener). UDP 16367/16368 and the socket under /tmp are reclaimed first;
# port 16364 (the user's ndn-ice platform) is never touched.
#
# Usage: tests/run-rice-clj-interop.sh [NDND_ROOT]
#   NDND_ROOT defaults to $HOME/Documents/ndn-reflexive/ndnd.
#   go and clojure must be on PATH.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"   # icn-rice checkout
NDND_ROOT="${1:-${NDND_ROOT:-$HOME/Documents/ndn-reflexive/ndnd}}"
WORK=/tmp/ndn-rice-clj
SOCK="$WORK/ndnd.sock"
CONF="$WORK/ndnd.json"
NDND_PORT=16367
CLJ_PORT=16368
NDND_BIN="$WORK/ndnd"
GO_SERVER_BIN="$WORK/rice-server"
GO_CLIENT_BIN="$WORK/rice-client"
CLJ="clojure -J-Djava.net.preferIPv4Stack=true"

mkdir -p "$WORK"

NDND_PID=""
GO_APP_PID=""
CLJ_PID=""
cleanup() {
  [ -n "$NDND_PID" ] && kill "$NDND_PID" 2>/dev/null || true
  [ -n "$GO_APP_PID" ] && kill "$GO_APP_PID" 2>/dev/null || true
  [ -n "$CLJ_PID" ] && kill "$CLJ_PID" 2>/dev/null || true
  pkill -f "ndn-rice-clj/ndnd" 2>/dev/null || true
  pkill -f "ndn-rice-clj/rice" 2>/dev/null || true
}
trap cleanup EXIT

# Reclaim the test ports and socket from earlier aborted runs.
for pid in $(lsof -tiUDP:$NDND_PORT 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
for pid in $(lsof -tiUDP:$CLJ_PORT 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
rm -f "$SOCK" "$WORK"/*.log
sleep 0.3

echo "== building (Go: patched NDNd + reference apps) =="
(cd "$NDND_ROOT" && go build -o "$NDND_BIN" ./cmd/ndnd) \
  || { echo "FAIL: ndnd build (NDND_ROOT=$NDND_ROOT)"; exit 1; }
(cd "$REPO/ndn-go" && go build -o "$GO_SERVER_BIN" ./cmd/rice-server) \
  || { echo "FAIL: rice-server build"; exit 1; }
(cd "$REPO/ndn-go" && go build -o "$GO_CLIENT_BIN" ./cmd/rice-client) \
  || { echo "FAIL: rice-client build"; exit 1; }

start_ndnd() {
  cat > "$CONF" <<EOF
{
  "core": {
    "log_level": "TRACE"
  },
  "faces": {
    "unix": {
      "socket_path": "$SOCK"
    },
    "udp": {
      "enabled_unicast": true,
      "port_unicast": $NDND_PORT,
      "enabled_multicast": false
    },
    "tcp": {
      "enabled": false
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
  "$NDND_BIN" fw run "$CONF" > "$WORK/ndnd.log" 2>&1 &
  NDND_PID=$!
  for _ in $(seq 1 50); do
    [ -S "$SOCK" ] && break
    sleep 0.1
  done
  if [ ! -S "$SOCK" ]; then
    echo "FAIL: ndnd did not create the unix socket"
    cat "$WORK/ndnd.log"
    exit 1
  fi
}

stop_ndnd() {
  [ -n "$NDND_PID" ] && kill "$NDND_PID" 2>/dev/null || true
  [ -n "$NDND_PID" ] && wait "$NDND_PID" 2>/dev/null || true
  NDND_PID=""
  rm -f "$SOCK"
  sleep 0.2
}

wait_for() {
  local what="$1" pattern="$2" file="$3"
  for _ in $(seq 1 150); do
    grep -q "$pattern" "$file" 2>/dev/null && return 0
    sleep 0.1
  done
  echo "FAIL: $what did not become ready (pattern: $pattern)"
  cat "$file"
  return 1
}

PASS=1
check() {
  local what="$1" pattern="$2" file="$3"
  if grep -q "$pattern" "$file" 2>/dev/null; then
    echo "  OK: $what"
  else
    echo "  FAIL: $what (pattern: $pattern)"
    PASS=0
  fi
}

# ---------------------------------------------------------------------------
# Direction 1: icn-clj client -> NDNd -> Go server
# ---------------------------------------------------------------------------
echo "== Direction 1: icn-clj client -> NDNd -> Go server =="
start_ndnd

"$GO_SERVER_BIN" "$SOCK" 800ms > "$WORK/go-server.log" 2>&1 &
GO_APP_PID=$!
wait_for "Go server" "RICE-SERVER-READY" "$WORK/go-server.log" || { stop_ndnd; exit 1; }

( cd "$REPO/ndn-clj" && eval "$CLJ -M:rice-client 127.0.0.1 $NDND_PORT /rice/demo/compute input=interop1" ) \
  > "$WORK/clj-client.log" 2>&1
CLJ_STATUS=$?
kill "$GO_APP_PID" 2>/dev/null || true; GO_APP_PID=""
stop_ndnd

echo "  -- client (icn-clj) --"
cat "$WORK/clj-client.log"
echo "  -- server (Go) --"
cat "$WORK/go-server.log"

EXPECTED=$(printf 'inputinterop1' | shasum -a 256 | cut -d' ' -f1)
[ "$CLJ_STATUS" -eq 0 ] || { echo "FAIL: icn-clj client exit status $CLJ_STATUS"; PASS=0; }
check "icn-clj client got the Go server result" "RESULT: sha256=$EXPECTED params=1" "$WORK/clj-client.log"
check "icn-clj client completed the handshake" "received D1" "$WORK/clj-client.log"
check "icn-clj client saw the thunk update path" "thunk not ready yet" "$WORK/clj-client.log"
check "Go server saw the handshake and answered" "received D2" "$WORK/go-server.log"
check "Trigger Interest created a template" "Reflexive template added" "$WORK/ndnd.log"
check "I2 routed via the template" "Reflexive Interest via template" "$WORK/ndnd.log"
check "template removed upon D1" "Reflexive template removed" "$WORK/ndnd.log"

# ---------------------------------------------------------------------------
# Direction 2: Go client -> NDNd -> icn-clj server
# ---------------------------------------------------------------------------
echo "== Direction 2: Go client -> NDNd -> icn-clj server =="
start_ndnd

( cd "$REPO/ndn-clj" && eval "$CLJ -M:rice-server $CLJ_PORT 800" ) > "$WORK/clj-server.log" 2>&1 &
CLJ_PID=$!
wait_for "icn-clj server" "RICE-SERVER-READY" "$WORK/clj-server.log" || { stop_ndnd; exit 1; }

NDN_CLIENT_TRANSPORT="unix://$SOCK" "$NDND_BIN" fw route-add \
  prefix=/rice face="udp4://127.0.0.1:$CLJ_PORT" > "$WORK/route-add.log" 2>&1 \
  || { echo "FAIL: route-add"; cat "$WORK/route-add.log"; stop_ndnd; exit 1; }

"$GO_CLIENT_BIN" "$SOCK" /rice/demo/compute input=interop2 > "$WORK/go-client.log" 2>&1
GO_STATUS=$?
kill "$CLJ_PID" 2>/dev/null || true; CLJ_PID=""
stop_ndnd

echo "  -- client (Go) --"
cat "$WORK/go-client.log"
echo "  -- server (icn-clj) --"
cat "$WORK/clj-server.log"

EXPECTED=$(printf 'inputinterop2' | shasum -a 256 | cut -d' ' -f1)
[ "$GO_STATUS" -eq 0 ] || { echo "FAIL: Go client exit status $GO_STATUS"; PASS=0; }
check "Go client got the icn-clj server result" "RESULT: sha256=$EXPECTED params=1" "$WORK/go-client.log"
check "Go client completed the handshake" "received D1" "$WORK/go-client.log"
check "Go client saw the thunk update path" "thunk not ready yet" "$WORK/go-client.log"
check "icn-clj server decrypted the handshake secret" "decrypted parameters" "$WORK/clj-server.log"
check "icn-clj server sent D1" "sent D1" "$WORK/clj-server.log"
check "icn-clj server served the thunk result" "result served" "$WORK/clj-server.log"
check "Trigger Interest created a template" "Reflexive template added" "$WORK/ndnd.log"
check "I2 routed via the template" "Reflexive Interest via template" "$WORK/ndnd.log"
check "template removed upon D1" "Reflexive template removed" "$WORK/ndnd.log"

if [ "$PASS" -eq 1 ]; then
  echo "RICE-CLJ-INTEROP: PASS"
  exit 0
else
  echo "RICE-CLJ-INTEROP: FAIL"
  echo "== ndnd log (tail) =="
  tail -40 "$WORK/ndnd.log"
  exit 1
fi

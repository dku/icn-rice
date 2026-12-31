#!/bin/bash
# RICE interop test, both directions:
#   1. C++ client -> NFD -> TCP -> ndnd -> Go server
#   2. Go client -> ndnd -> TCP -> NFD -> C++ server
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="${WORKSPACE:-/Users/dku/Documents/ndn-reflexive}"
NDND_ROOT="$ROOT/ndnd"
WORK=/tmp/ndn-rice
NDND_SOCK="$WORK/ndnd.sock"
NFD_SOCK="$WORK/nfd.sock"
NDND_BIN="$ROOT/apps-go/ndnd"
GO_SERVER="$ROOT/apps-go/rice-server"
GO_CLIENT="$ROOT/apps-go/rice-client"
CXX_SERVER="$REPO/ndn-cxx/build/bin/rice-server"
CXX_CLIENT="$REPO/ndn-cxx/build/bin/rice-client"
NFD_BIN="$ROOT/build-nfd/bin/nfd"
NFDC_BIN="$ROOT/build-nfd/bin/nfdc"
export DYLD_LIBRARY_PATH="$ROOT/install/lib"
export HOME="$WORK/home"
export NDN_CLIENT_TRANSPORT="unix://$NFD_SOCK"

mkdir -p "$WORK" "$HOME"
pkill -f "apps-go/ndnd" 2>/dev/null || true
pkill -f "apps-go/rice-" 2>/dev/null || true
pkill -f "ndn-reflexive/build-nfd/bin/nfd" 2>/dev/null || true
pkill -f "ndn-cxx/build/bin/rice-" 2>/dev/null || true
for pid in $(lsof -tiTCP:16363 -sTCP:LISTEN 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
# NOTE: never touch port 16364; the user's ndn-ice platform ndnd owns it.
rm -f "$NDND_SOCK" "$NFD_SOCK" "$WORK"/ndnd-rice.log "$WORK"/nfd-rice.log \
  "$WORK"/rice-*.log "$WORK"/interop-*.log
sleep 0.3

cleanup() {
  kill "$GO_SERVER_PID" "$NDND_PID" "$CXX_SERVER_PID" "$NFD_PID" 2>/dev/null || true
  pkill -f "apps-go/rice-" 2>/dev/null || true
  pkill -f "ndn-cxx/build/bin/rice-" 2>/dev/null || true
}
trap cleanup EXIT
GO_SERVER_PID=""; NDND_PID=""; CXX_SERVER_PID=""; NFD_PID=""

cat > "$WORK/ndnd-rice-interop.json" <<EOF
{
  "core": {
    "log_level": "TRACE"
  },
  "faces": {
    "unix": {
      "socket_path": "$NDND_SOCK"
    },
    "tcp": {
      "enabled": true,
      "port_unicast": 16363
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

echo "== starting ndnd (TCP 16363) =="
"$NDND_BIN" fw run "$WORK/ndnd-rice-interop.json" > "$WORK/ndnd-rice.log" 2>&1 &
NDND_PID=$!
for i in $(seq 1 50); do [ -S "$NDND_SOCK" ] && break; sleep 0.1; done
[ -S "$NDND_SOCK" ] || { echo "FAIL: ndnd socket"; exit 1; }

echo "== starting NFD =="
"$NFD_BIN" --config "$REPO/tests/nfd-rice.conf" > "$WORK/nfd-rice.log" 2>&1 &
NFD_PID=$!
for i in $(seq 1 50); do [ -S "$NFD_SOCK" ] && break; sleep 0.1; done
[ -S "$NFD_SOCK" ] || { echo "FAIL: nfd socket"; exit 1; }

echo "== connecting NFD to ndnd =="
NFDC_OUT=$("$NFDC_BIN" face create "tcp4://127.0.0.1:16363" 2>&1)
FACE_ID=$(echo "$NFDC_OUT" | grep -o 'id=[0-9]*' | head -1 | cut -d= -f2)
echo "face id=$FACE_ID"
[ -n "$FACE_ID" ] || { echo "FAIL: face create: $NFDC_OUT"; exit 1; }
"$NFDC_BIN" route add /rice "$FACE_ID" >/dev/null 2>&1

# ndnd-side route for direction 2 (Go client -> ndnd -> NFD -> C++ server).
# ndnd speaks the NFD management protocol, so nfdc can manage it as well.
NDND_FACE_ID=$(NDN_CLIENT_TRANSPORT="unix://$NDND_SOCK" "$NFDC_BIN" face list 2>/dev/null \
  | grep "tcp4://127.0.0.1:16363" | grep -o 'faceid=[0-9]*' | head -1 | cut -d= -f2)
echo "ndnd face id=$NDND_FACE_ID"
if [ -n "$NDND_FACE_ID" ]; then
  NDN_CLIENT_TRANSPORT="unix://$NDND_SOCK" "$NFDC_BIN" route add /rice "$NDND_FACE_ID" >/dev/null 2>&1
fi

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

# ---- direction 1: C++ client -> NFD -> ndnd -> Go server ----
echo "== direction 1: C++ client -> NFD -> ndnd -> Go server =="
"$GO_SERVER" "$NDND_SOCK" 800ms > "$WORK/interop-go-server.log" 2>&1 &
GO_SERVER_PID=$!
for i in $(seq 1 50); do
  grep -q "RICE-SERVER-READY" "$WORK/interop-go-server.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "RICE-SERVER-READY" "$WORK/interop-go-server.log" 2>/dev/null || {
  echo "FAIL: go server did not start"; exit 1; }

"$CXX_CLIENT" "unix://$NFD_SOCK" /rice/demo/compute input=interop1 > "$WORK/interop-cxx-client.log" 2>&1
CXX_STATUS=$?
EXPECTED=$(printf 'inputinterop1' | shasum -a 256 | cut -d' ' -f1)
check "C++ client got the Go server result" "RESULT: sha256=$EXPECTED params=1" "$WORK/interop-cxx-client.log"
check "C++ client completed the handshake" "received D1" "$WORK/interop-cxx-client.log"
kill "$GO_SERVER_PID" 2>/dev/null || true
sleep 0.3

# ---- direction 2: Go client -> ndnd -> NFD -> C++ server ----
echo "== direction 2: Go client -> ndnd -> NFD -> C++ server =="
"$CXX_SERVER" "unix://$NFD_SOCK" 800 > "$WORK/interop-cxx-server.log" 2>&1 &
CXX_SERVER_PID=$!
for i in $(seq 1 50); do
  grep -q "RICE-SERVER: registered" "$WORK/interop-cxx-server.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "RICE-SERVER: registered" "$WORK/interop-cxx-server.log" 2>/dev/null || {
  echo "FAIL: cxx server did not start"; exit 1; }

"$GO_CLIENT" "$NDND_SOCK" /rice/demo/compute input=interop2 > "$WORK/interop-go-client.log" 2>&1
GO_STATUS=$?
EXPECTED=$(printf 'inputinterop2' | shasum -a 256 | cut -d' ' -f1)
check "Go client got the C++ server result" "RESULT: sha256=$EXPECTED params=1" "$WORK/interop-go-client.log"
check "Go client completed the handshake" "received D1" "$WORK/interop-go-client.log"

if [ "$PASS" -eq 1 ]; then
  echo "RICE-INTEROP: PASS"
  exit 0
else
  echo "RICE-INTEROP: FAIL"
  echo "== C++ client log ==";  cat "$WORK/interop-cxx-client.log"  2>/dev/null
  echo "== Go server log ==";    cat "$WORK/interop-go-server.log"  2>/dev/null
  echo "== Go client log ==";    cat "$WORK/interop-go-client.log"  2>/dev/null
  echo "== C++ server log ==";   cat "$WORK/interop-cxx-server.log" 2>/dev/null
  echo "== NFD log tail ==";     tail -30 "$WORK/nfd-rice.log"
  echo "== ndnd log tail ==";    tail -30 "$WORK/ndnd-rice.log"
  exit 1
fi

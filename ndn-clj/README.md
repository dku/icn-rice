# icn-clj RICE implementation (NDN-RICE/1)

RICE (Remote Method Invocation in ICN) for NDN in Clojure, implementing
**draft-kutscher-icnrg-rice-00** on top of Reflexive Forwarding, wire
profile NDN-RICE/1 (see the repository PROFILE.md). Byte-compatible with
the ndn-cxx (`ndn-cxx/`) and ndn-go (`ndn-go/`) implementations in this
repository; the interop suite proves both directions against the Go apps
through a patched NDNd forwarder.

Built on the [icn-clj](https://github.com/dku/icn-clj) NDN library
(pinned git dependency in `deps.edn`). The `icn-clj.reflexive` namespace
provides the NDN-RF/1 layer (ReflexiveNameComponent type 59, Trigger and
Reflexive Interests) that RICE runs on; it lives in the
[icn-reflexive-forwarding](https://github.com/dku/icn-reflexive-forwarding)
repository under `ndn-clj/` and is consumed here as a git dependency.

## Namespaces

| Namespace | Purpose |
|---|---|
| `rice.profile` | NDN-RICE/1 codecs: HandshakeRecord (h= component of I1), I2Record (I2 ApplicationParameters), D2 parameter encoding, D1 thunk payload, thunk update, base64url |
| `rice.crypto` | X25519 ECDH, HKDF-SHA256 key/nonce derivation, AES-256-GCM parameter encryption |
| `rice.client` | `invoke!`: I1 -> answer I2 with D2 (AEAD-encrypted params) -> D1 -> thunk polling |
| `rice.server` | `serve!`: I1 -> I2, D2 -> session + D1, thunk serving; no state before D2 (SYN-flood resistance) |

Client and server run over any icn-clj transport: a stream face
(`icn-clj.face.stream`) or a UDP socket (a direct server, or a forwarder
with Reflexive Forwarding). The demo apps use UDP:

```clojure
;; server side (background thread)
(def server (future (server/serve! {:socket (udp/open 16368)}
                                   {:method-prefix (name/from-uri "/rice/demo/compute")
                                    :thunk-prefix (name/from-uri "/rice/demo/thunk")
                                    :compute-delay-ms 800
                                    :handler my-method-handler})))

;; client side
(client/invoke! {:socket (udp/open 0) :host "127.0.0.1" :port 16368}
                {:method-prefix (name/from-uri "/rice/demo/compute")
                 :params [{:key "input" :value (.getBytes "hello" "UTF-8")}]
                 :ecdh? true})
;; => {:ok true, :content #object["[B" ...], :thunk-name [...], ...}
```

## Run the tests

```sh
clojure -J-Djava.net.preferIPv4Stack=true -M:test   # 15 tests, 69 assertions
```

The IPv4 flag matters on macOS (the JVM otherwise binds UDP sockets to
IPv6 and misses IPv4 datagrams). The tests cover the wire codecs against
independently computed byte vectors (pinning compatibility with the Go/C++
encoders), X25519/HKDF/AES-GCM (including RFC 5869 test vectors), and
forwarder-free UDP loopback exchanges with and without ECDH parameter
encryption.

## Demo apps

```sh
clojure -J-Djava.net.preferIPv4Stack=true -M:rice-server [bind-port] [delay-ms]
clojure -J-Djava.net.preferIPv4Stack=true -M:rice-client [host] [port] [method-prefix] [key=value ...]
```

The demo method `compute` concatenates each parameter's key and value,
returns `sha256=<hex> params=<n>`, and takes ~800 ms so the thunk "not
ready yet" update path is exercised.

## Interop with the Go implementation

`../tests/run-rice-clj-interop.sh` runs both directions through a patched
NDNd forwarder (Reflexive Forwarding patches applied):

1. icn-clj client -> NDNd -> Go server (`ndn-go/cmd/rice-server`)
2. Go client (`ndn-go/cmd/rice-client`) -> NDNd -> icn-clj server

It asserts the application milestones (handshake, decrypted parameters,
thunk updates, `RESULT: sha256=...`) and the forwarder template behavior
(template added, I2 via template, template removed at D1).

## Wire notes

* ApplicationParameters is TLV 0x24 (36) per the NDN v0.3 spec; requires
  icn-clj >= the commit fixing `icn-clj.packet/APP-PARAMS` (pinned in
  `deps.edn`).
* The I2 name carries a ParamsSha256DigestComponent whose value is the
  SHA-256 of the full ApplicationParameters TLV block (type + length +
  value), matching the NDNd engine.
* D2's signature is the client authentication hook; the server decides via
  its `:auth?` callback (the demo accepts any well-formed signed D2).

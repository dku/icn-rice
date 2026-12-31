# icn-rice

RICE (Remote Method Invocation in ICN) for NDN, implementing
**draft-kutscher-icnrg-rice-00** (Krol, Habak, Oran, Kutscher, Psaras, 2018)
on top of **Reflexive Forwarding**
(draft-irtf-icnrg-reflexive-forwarding, see the companion repository
[icn-reflexive-forwarding](https://github.com/dku/icn-reflexive-forwarding)).

Three self-contained implementations:

* `ndn-cxx/` — C++ library (`librice`, CMake) with `rice::Client` and
  `rice::Server` classes, plus `rice-server`/`rice-client` demo tools.
* `ndn-go/` — Go module `github.com/dku/icn-rice/ndn-go` with the `rice`
  package, plus `cmd/rice-server`/`cmd/rice-client` demo tools.
* `ndn-clj/` — Clojure namespaces `rice.profile`, `rice.crypto`,
  `rice.client`, `rice.server` on top of the
  [icn-clj](https://github.com/dku/icn-clj) NDN library, plus
  `cmd/rice_server.clj`/`cmd/rice_client.clj` demo tools.

All three implementations are wire-compatible (NDN-RICE/1, see
[PROFILE.md](PROFILE.md)) and interoperate: the mixed NFD/ndnd chain is
proven by the C++/Go interop suite in both directions, and the icn-clj
implementation interoperates with the Go apps in both directions through a
patched NDNd forwarder (`tests/run-rice-clj-interop.sh`).

## How RICE maps onto Reflexive Forwarding

RICE-00's 4-way handshake needs a reverse path from the server back to the
client (the draft injects short-lived FIB entries for that purpose). This
implementation replaces those entries with the template PIT entry of
Reflexive Forwarding:

```
client                          forwarder                  server
  | I1 (Trigger Interest,          |  template PIT keyed      |
  |  name ends with RNC=rnp)  ---> |  by rnp created     ---> | execute guard:
  |                                |                           | nothing allocated
  | <---- I2 (Reflexive Interest,  |  routed via template <---- | before D2
  |   <rnp>/i2 + AppParams)        |  (no FIB lookup)          |
  | D2 (Data: params, optionally   |                      ---> | authorize + run
  |  AEAD-encrypted; signature =   |                           | method
  |  client auth)                  |                           |
  | <---- D1 (Data: thunk name,    |  template removed         |
  |   estimate, token)             |                           |
  | poll thunk (MustBeFresh)  <--------------------------------> thunk served
```

The handshake's PIT-state lifetime problem (draft Section 3.7) is handled by
the forwarders' lifetime inflation, and template removal on D1 is the
forwarders' Trigger-Data behavior. **No forwarder changes are needed beyond
Reflexive Forwarding itself.**

## Building and testing

Prerequisites: the patched forwarders (NFD and ndnd with Reflexive
Forwarding, see [icn-reflexive-forwarding](https://github.com/dku/icn-reflexive-forwarding)),
arm64 Homebrew Boost/OpenSSL for the C++ side, Go 1.24+, and Clojure for
the ndn-clj side.

```sh
make build-cxx WORKSPACE=/path/to/reflexive-workspace   # C++ library + tools
make test-cxx                                           # C++ unit tests
make test-go                                            # Go unit tests
make test-clj                                           # Clojure unit tests
make e2e-nfd                                            # C++ apps over NFD
make e2e-ndnd                                           # Go apps over ndnd
make interop                                            # C++ <-> Go, mixed chain
make interop-clj                                        # icn-clj <-> Go, both directions
```

The demo method `compute` concatenates the parameters, returns their SHA-256
plus the parameter count, and takes ~800 ms, so the test exercises the
thunk's "not ready yet" update path before the result.

## Security properties implemented

* **Client authentication**: D2 is signed by the client; the server's
  authorization policy decides (hook: `setAuthCallback`).
* **Shared secret**: X25519 ephemeral keys are exchanged in I1/I2; the secret
  is derived with HKDF-SHA256 and encrypts the D2 parameters with
  AES-256-GCM (same-handshake, since NDN-RICE/1 carries keys in the
  handshake itself).
* **SYN-flood resistance**: no server state is allocated before an
  authorized D2 arrives.

## License

Original code: MIT. Third-party notes in [THIRD-PARTY.md](THIRD-PARTY.md).

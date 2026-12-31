# Third-party components

This repository does not contain copies of third-party source trees.

| Component | License | Use |
|---|---|---|
| [ndn-cxx](https://github.com/named-data/ndn-cxx) | LGPL-3.0 | The C++ library links against an ndn-cxx installation (discovered via pkg-config). No ndn-cxx source is included; binaries linking ndn-cxx must comply with the LGPL-3.0 (relinking requirement). |
| [NDNd](https://github.com/named-data/ndnd) | MIT | The Go module depends on `github.com/named-data/ndnd v1.5.3` (see `ndn-go/go.mod`/`go.sum`). |
| [icn-clj](https://github.com/dku/icn-clj) | MIT | The Clojure implementation depends on the icn-clj NDN library (pinned git dependency in `ndn-clj/deps.edn`). |
| [OpenSSL](https://www.openssl.org) | Apache-2.0 | X25519, HKDF-SHA256 and AES-256-GCM in the C++ library. |
| Go standard library | BSD-3-Clause | `crypto/ecdh`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher` in the Go library. |
| Java standard library (JDK 11+) | GPL-2.0+CE | `KeyAgreement` X25519, `Mac` HmacSHA256 (HKDF), `Cipher` AES/GCM, `MessageDigest` SHA-256 in the Clojure library. |

The protocol specification is
[draft-kutscher-icnrg-rice-00](https://datatracker.ietf.org/doc/html/draft-kutscher-icnrg-rice-00),
an IETF Contribution (see https://www.ietf.org/ipr/). The NDN-RICE/1 wire
profile in PROFILE.md pins the encodings the draft leaves open.

Running RICE requires forwarders with Reflexive Forwarding support:
[icn-reflexive-forwarding](https://github.com/dku/icn-reflexive-forwarding)
(patch sets for NFD and NDNd).

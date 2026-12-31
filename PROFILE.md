# NDN-RICE/1 wire profile

RICE-00 (draft-kutscher-icnrg-rice-00) describes the protocol generically and
leaves the NDN encodings open ("TODO" markers for the handshake timeout,
message formats, etc.). NDN-RICE/1 is the profile implemented by the ndn-cxx
and ndn-go code in this repository; both stacks are byte-compatible with it,
and the interop suite proves the mixed chain end to end.

## Layer model

RICE runs over NDN with Reflexive Forwarding (NDN-RF/1, see the
icn-reflexive-forwarding repository). The forwarder behavior is exactly the
NDN-RF/1 behavior:

* I1 is a **Trigger Interest**: its name ends with a ReflexiveNameComponent
  (TLV 59) carrying a fresh 128-bit Reflexive Name Prefix (RNP). The
  forwarder creates a template PIT entry keyed by the RNP.
* I2 is a **Reflexive Interest**: its name starts with the RNC. The forwarder
  routes it over the I1 template's incoming faces, bypassing the FIB and the
  strategy, and inflates the I1 PIT entry's lifetime (covering the
  application-timescale handshake).
* D1 is the **Trigger Data** answering I1; forwarding it removes the
  template (and D2 is Reflexive Data, which is never cached).

The draft's temporary FIB entries (Section 3.3) are therefore not used, and
the draft's "the forwarder also increases the expiry timer of I1's PIT entry"
falls out of the NDN-RF/1 lifetime inflation.

## Names

| Item | Shape |
| --- | --- |
| Method name | application-defined, e.g. `/rice/demo/compute` |
| I1 (Trigger Interest) | `<method>/h=<base64url(HandshakeRecord)>/<RNC=rnp>` |
| I2 (Reflexive Interest) | `<RNC=rnp>/i2` |
| D2 (Data) | name = I2 name (including the `params-sha256` digest component appended by the NDN libraries for the I2 ApplicationParameters) |
| D1 (Data) | name = I1 name |
| Thunk name | application-defined under a thunk prefix, e.g. `/rice/demo/thunk/inv-<n>`; the server returns it in D1 |
| Thunk poll Interest | `<thunk>[/t=<base64url(token)>]`, `MustBeFresh=true` |

The handshake identifier of the draft Section 3.3 is the RNP itself; the
additional handshake material rides in the `h=` generic name component of I1,
so no new Interest TLV is needed (any NDN forwarder with NDN-RF/1 support
carries it). Component values are constructed as raw bytes; the `h=` and
`t=` prefixes are byte strings, not URI-parsed typed components.

## Message formats

All integer fields are big-endian; all structures start with a
`ProfileVersion = 1` byte where noted.

**HandshakeRecord** (in the `h=` component of I1, base64url, unpadded):

```
+--------+--------+---------------------+---------------------+
| ver=1  | flags  | ClientNonce (16B)   | ClientKey (32B)?    |
+--------+--------+---------------------+---------------------+
flags bit0 (0x01): ClientKey (X25519 public) present  -> ECDH requested
```

**I2Record** (in the I2 Interest ApplicationParameters, TLV 0x24):

```
+--------+--------+---------------------+---------------------+
| ver=1  | flags  | ServerNonce (16B)   | ServerKey (32B)?    |
+--------+--------+---------------------+---------------------+
flags bit0 (0x01): ServerKey (X25519 public) present
```

**D2 content**:

```
+--------+--------+
| ver=1  | flags  |  Parameters: repeated [KeyLen u8 | Key | ValueLen u32 | Value]
+--------+--------+
flags bit1 (0x02): the Parameters are AEAD-encrypted; the content is then
[ver | flags=0x02 | AES-256-GCM(plaintext) || tag(16B)]
```

D2's signature is the client authentication (Section 3.5); the server's
authorization callback decides. A server-issued token from D1 may be appended
to thunk polls (`t=` component) for command/opaque sessions.

**D1 content**:

```
+--------+--------+----------+-----------------+-------------+----------+--------+
| ver=1  | flags  | ThunkLen | ThunkName wire  | EstimateMs  | TokenLen | Token  |
|        |        | (u16)    | (Name TLV)      | (u64)       | (u16)    |        |
+--------+--------+----------+-----------------+-------------+----------+--------+
```

**Thunk responses**: a Data with ContentType `Blob` (0) carries the result;
a Data with ContentType `1026` (RICE-ThunkUpdate) carries
`[ver=1 | EstimateMs u64]` and means "not ready, retry in EstimateMs".
Both are signed and published with `FreshnessPeriod = 0`; polls use
`MustBeFresh = true`, so a cached "not ready" reply is never served for a
later poll (dynamic content, draft Section 3.7).

## Shared secret derivation (draft Section 3.4)

```
shared   = X25519(ClientKey, ServerKey)                       (32B)
key      = HKDF-SHA256(IKM=shared,
                       salt=ClientNonce || ServerNonce,
                       info="ndn-rice/1")                     (32B)
nonce    = HKDF-SHA256(IKM=shared, salt=..., info="ndn-rice/1-nonce")  (12B)
D2 params encrypted with AES-256-GCM(key, nonce, aad="", plaintext)
```

NDN-RICE/1 exchanges the ephemeral keys during the handshake itself, so the
parameters of the *current* handshake are encrypted (the draft's
"previous handshakes" wording applies to its no-inline-keys design; the
property is strictly stronger here).

## Non-goals / notes

* Referentially transparent caching: thunk names are unique per invocation,
  so results are not cacheable. A server can implement deterministic thunk
  naming (Section 3.7) for transparent methods without any wire change.
* Chunked parameter transfer: D2 supports multiple parameters in one Data;
  the draft's chunked I2/D2 exchange maps to one I2 per D2 chunk, which the
  client answers as described.
* The RICE-00 sections on security tokens and session continuation are
  carried by the D1 token and the thunk name respectively; enforcement is
  application policy (hooks provided).

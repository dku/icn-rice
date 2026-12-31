(ns rice.profile
  "NDN-RICE/1 wire profile (draft-kutscher-icnrg-rice-00 on top of
  NDN-RF/1 Reflexive Forwarding). See PROFILE.md of the icn-rice repository.

  Byte-compatible with the ndn-cxx and ndn-go implementations: HandshakeRecord
  in the h= component of I1, I2Record in the I2 ApplicationParameters, D2
  parameter encoding (optionally AEAD-encrypted), D1 thunk payload, and thunk
  update Data."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.reflexive :as rf])
  (:import [java.util Base64]
           [java.nio.charset StandardCharsets]))

;; ---------------------------------------------------------------------------
;; Constants
;; ---------------------------------------------------------------------------

(def PROFILE-VERSION 1)
(def CONTENT-TYPE-THUNK-UPDATE 1026)

(def NONCE-LENGTH 16)
(def X25519-KEY-LENGTH 32)
(def DERIVED-KEY-LENGTH 32)
(def GCM-NONCE-LENGTH 12)
(def GCM-TAG-LENGTH 16)

(def FLAG-ECDH 0x01)
(def FLAG-ENCRYPTED-PARAMS 0x02)

(def HKDF-INFO-KEY "ndn-rice/1")
(def HKDF-INFO-NONCE "ndn-rice/1-nonce")

;; ---------------------------------------------------------------------------
;; base64url (unpadded) and fixed-width integers (big-endian)
;; ---------------------------------------------------------------------------

(defn b64url-encode ^String [^bytes b]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) b))

(defn b64url-decode ^bytes [^String s]
  (.decode (Base64/getUrlDecoder) s))

(defn u16->bytes ^bytes [v]
  (byte-array [(unchecked-byte (bit-shift-right v 8))
               (unchecked-byte (bit-and v 0xff))]))

(defn u32->bytes ^bytes [v]
  (byte-array [(unchecked-byte (bit-shift-right v 24))
               (unchecked-byte (bit-and (bit-shift-right v 16) 0xff))
               (unchecked-byte (bit-and (bit-shift-right v 8) 0xff))
               (unchecked-byte (bit-and v 0xff))]))

(defn u64->bytes ^bytes [v]
  (byte-array [(unchecked-byte (bit-shift-right v 56))
               (unchecked-byte (bit-and (bit-shift-right v 48) 0xff))
               (unchecked-byte (bit-and (bit-shift-right v 40) 0xff))
               (unchecked-byte (bit-and (bit-shift-right v 32) 0xff))
               (unchecked-byte (bit-and (bit-shift-right v 24) 0xff))
               (unchecked-byte (bit-and (bit-shift-right v 16) 0xff))
               (unchecked-byte (bit-and (bit-shift-right v 8) 0xff))
               (unchecked-byte (bit-and v 0xff))]))

(defn bytes->u16 [^bytes b]
  (+ (bit-shift-left (bit-and (aget b 0) 0xff) 8)
     (bit-and (aget b 1) 0xff)))

(defn bytes->u32 [^bytes b]
  (+ (bit-shift-left (bit-and (aget b 0) 0xff) 24)
     (bit-shift-left (bit-and (aget b 1) 0xff) 16)
     (bit-shift-left (bit-and (aget b 2) 0xff) 8)
     (bit-and (aget b 3) 0xff)))

(defn bytes->u64 [^bytes b]
  (reduce (fn [acc i] (+ (bit-shift-left acc 8) (bit-and (aget b i) 0xff)))
          0 (range 8)))

;; ---------------------------------------------------------------------------
;; HandshakeRecord (in the h= component of I1)
;;   [ver | flags | ClientNonce 16B | ClientKey 32B?]
;; ---------------------------------------------------------------------------

(defn encode-handshake-record
  ^bytes [{:keys [flags client-nonce client-key]}]
  (tlv/cat-bytes
   (byte-array [PROFILE-VERSION (unchecked-byte (or flags 0))])
   client-nonce
   (when (pos? (bit-and (or flags 0) FLAG-ECDH)) client-key)))

(defn decode-handshake-record
  "HandshakeRecord map, or nil when malformed."
  [^bytes wire]
  (when (and wire (>= (alength wire) (+ 2 NONCE-LENGTH))
             (= PROFILE-VERSION (aget wire 0)))
    (let [flags (aget wire 1)
          nonce (java.util.Arrays/copyOfRange wire 2 (+ 2 NONCE-LENGTH))]
      (cond-> {:flags flags :client-nonce nonce}
        (pos? (bit-and flags FLAG-ECDH))
        (assoc :client-key
               (when (>= (alength wire) (+ 2 NONCE-LENGTH X25519-KEY-LENGTH))
                 (java.util.Arrays/copyOfRange wire (+ 2 NONCE-LENGTH)
                                               (+ 2 NONCE-LENGTH X25519-KEY-LENGTH))))))))

;; ---------------------------------------------------------------------------
;; I2Record (in the I2 ApplicationParameters)
;;   [ver | flags | ServerNonce 16B | ServerKey 32B?]
;; ---------------------------------------------------------------------------

(defn encode-i2-record
  ^bytes [{:keys [flags server-nonce server-key]}]
  (tlv/cat-bytes
   (byte-array [PROFILE-VERSION (unchecked-byte (or flags 0))])
   server-nonce
   (when (pos? (bit-and (or flags 0) FLAG-ECDH)) server-key)))

(defn decode-i2-record
  "I2Record map, or nil when malformed."
  [^bytes wire]
  (when (and wire (>= (alength wire) (+ 2 NONCE-LENGTH))
             (= PROFILE-VERSION (aget wire 0)))
    (let [flags (aget wire 1)
          nonce (java.util.Arrays/copyOfRange wire 2 (+ 2 NONCE-LENGTH))]
      (cond-> {:flags flags :server-nonce nonce}
        (pos? (bit-and flags FLAG-ECDH))
        (assoc :server-key
               (when (>= (alength wire) (+ 2 NONCE-LENGTH X25519-KEY-LENGTH))
                 (java.util.Arrays/copyOfRange wire (+ 2 NONCE-LENGTH)
                                               (+ 2 NONCE-LENGTH X25519-KEY-LENGTH))))))))

;; ---------------------------------------------------------------------------
;; D2 content: [ver | flags | repeated [KeyLen u8 | Key | ValueLen u32 | Value]]
;;   with flags bit1 (0x02): the parameters are AEAD-encrypted and the
;;   content is [ver | flags=0x02 | AES-256-GCM(plaintext) || tag(16B)]
;; ---------------------------------------------------------------------------

(defn encode-d2-content
  ^bytes [flags params]
  (apply tlv/cat-bytes
         (byte-array [PROFILE-VERSION (unchecked-byte (or flags 0))])
         (for [{:keys [key value]} params
               :let [key-b (.getBytes ^String key StandardCharsets/UTF_8)
                     ^bytes value-b (if (bytes? value) value
                                       (.getBytes (str value) StandardCharsets/UTF_8))]]
           (tlv/cat-bytes
            (byte-array [(unchecked-byte (alength key-b))])
            key-b
            (u32->bytes (alength value-b))
            value-b))))

(defn decode-d2-content
  "Returns [flags params] or nil when malformed. params is a vector of
  {:key string :value bytes}."
  [^bytes wire]
  (when (and wire (>= (alength wire) 2) (= PROFILE-VERSION (aget wire 0)))
    (let [flags (aget wire 1)]
      (loop [off 2 params []]
        (if (>= off (alength wire))
          [flags params]
          (let [key-len (bit-and (aget wire off) 0xff)
                key-end (+ off 1 key-len)]
            (when (<= key-end (alength wire))
              (let [key-str (String. wire (inc off) key-len StandardCharsets/UTF_8)
                    val-len-b (java.util.Arrays/copyOfRange
                               wire key-end (+ key-end 4))]
                (when (= 4 (alength val-len-b))
                  (let [val-len (bytes->u32 val-len-b)
                        val-end (+ key-end 4 val-len)]
                    (when (<= val-end (alength wire))
                      (recur val-end
                             (conj params
                                   {:key key-str
                                    :value (java.util.Arrays/copyOfRange
                                            wire (+ key-end 4) val-end)})))))))))))))

;; ---------------------------------------------------------------------------
;; D1 content: [ver | flags | ThunkLen u16 | ThunkName wire | EstimateMs u64
;;              | TokenLen u16 | Token]
;; ---------------------------------------------------------------------------

(defn encode-d1-payload
  ^bytes [{:keys [flags thunk-name estimate-ms token]}]
  (let [thunk-wire (name/encode thunk-name)
        ^bytes token-b (or token (byte-array 0))]
    (tlv/cat-bytes
     (byte-array [PROFILE-VERSION (unchecked-byte (or flags 0))])
     (u16->bytes (alength thunk-wire))
     thunk-wire
     (u64->bytes estimate-ms)
     (u16->bytes (alength token-b))
     token-b)))

(defn decode-d1-payload
  "D1 payload map {:flags :thunk-name components :estimate-ms :token} or nil."
  [^bytes wire]
  (when (and wire (>= (alength wire) 2) (= PROFILE-VERSION (aget wire 0)))
    (let [flags (aget wire 1)
          thunk-len (bytes->u16 (java.util.Arrays/copyOfRange wire 2 4))
          thunk-wire (java.util.Arrays/copyOfRange wire 4 (+ 4 thunk-len))
          est-off (+ 4 thunk-len)
          token-off (+ est-off 8)]
      (when (<= token-off (alength wire))
        (let [estimate (bytes->u64 (java.util.Arrays/copyOfRange
                                    wire est-off token-off))
              token-len (when (<= (+ token-off 2) (alength wire))
                          (bytes->u16 (java.util.Arrays/copyOfRange
                                       wire token-off (+ token-off 2))))
              token (when token-len
                      (java.util.Arrays/copyOfRange wire (+ token-off 2)
                                                    (+ token-off 2 token-len)))]
          (when token
            {:flags flags
             :thunk-name (name/parse-typed
                          (:value (tlv/read-tlv thunk-wire 0)))
             :estimate-ms estimate
             :token token}))))))

;; ---------------------------------------------------------------------------
;; Thunk responses: ContentType 1026 carries [ver | EstimateMs u64]
;; ---------------------------------------------------------------------------

(defn encode-thunk-update
  ^bytes [{:keys [estimate-ms]}]
  (tlv/cat-bytes (byte-array [PROFILE-VERSION]) (u64->bytes estimate-ms)))

(defn decode-thunk-update
  "Thunk update map {:estimate-ms n} or nil."
  [^bytes wire]
  (when (and wire (>= (alength wire) 9) (= PROFILE-VERSION (aget wire 0)))
    {:estimate-ms (bytes->u64 (java.util.Arrays/copyOfRange wire 1 9))}))

;; ---------------------------------------------------------------------------
;; Names
;; ---------------------------------------------------------------------------

(defn make-i1-name
  "I1 (Trigger Interest) name: <method-prefix>/h=<b64url(record)>/<RNC=rnp>."
  [method-prefix record ^bytes rnp]
  (rf/trigger-name
   (conj (mapv #(if (bytes? %) % (tlv/utf8 (str %))) method-prefix)
         (tlv/utf8 (str "h=" (b64url-encode (encode-handshake-record record)))))
   rnp))

(defn parse-i1-name
  "Parse an I1 name: {:record :rnp :rnp-component :method-prefix}, or nil.
  Requires a trailing RNC (the RNP) and a preceding h= component."
  [components]
  (when (and (rf/trigger-name? components)
             (>= (count components) 2))
    (let [h-comp (nth components (- (count components) 2))]
      (when (bytes? h-comp)
        (let [hv (tlv/utf8-str h-comp)]
          (when (and (>= (count hv) 2) (= "h=" (subs hv 0 2)))
            (when-let [record (decode-handshake-record (b64url-decode (subs hv 2)))]
              {:record record
               :rnp (rf/trailing-rnp components)
               :rnp-component (peek (vec components))
               :method-prefix (subvec (vec components) 0 (- (count components) 2))})))))))

(defn make-i2-name
  "I2 (Reflexive Interest) name: <RNC=rnp>/i2."
  [rnp-component]
  [rnp-component (tlv/utf8 "i2")])

(defn make-thunk-interest-name
  "Append the t= token component when a non-empty token is given."
  [thunk-name token]
  (if (or (nil? token) (zero? (alength token)))
    (vec thunk-name)
    (conj (vec thunk-name)
          (tlv/utf8 (str "t=" (b64url-encode token))))))

(defn strip-thunk-token
  "Remove a trailing t= component."
  [components]
  (let [components (vec components)
        last (peek components)]
    (if (and (bytes? last) (> (alength last) 2)
             (= "t=" (tlv/utf8-str (java.util.Arrays/copyOfRange
                                    last 0 2))))
      (pop components)
      components)))

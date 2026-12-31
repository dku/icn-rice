(ns rice.crypto
  "NDN-RICE/1 shared-secret crypto: X25519 ECDH, HKDF-SHA256, AES-256-GCM
  (draft-kutscher-icnrg-rice-00 Section 3.4). Byte-compatible with the
  ndn-cxx (OpenSSL) and ndn-go (crypto/ecdh, crypto/hkdf) implementations."
  (:require [icn-clj.tlv :as tlv]
            [rice.profile :as profile])
  (:import [java.security KeyFactory KeyPairGenerator]
           [java.security.spec XECPublicKeySpec NamedParameterSpec]
           [javax.crypto Cipher KeyAgreement Mac]
           [javax.crypto.spec GCMParameterSpec SecretKeySpec]))

(defn generate-ecdh-keypair
  "An X25519 ephemeral key pair: {:public raw 32B little-endian u, :private PrivateKey}."
  []
  (let [kp (.generateKeyPair (KeyPairGenerator/getInstance "X25519"))
        spki (.getEncoded (.getPublic kp))]
    {:public (java.util.Arrays/copyOfRange spki (- (alength spki)
                                                   profile/X25519-KEY-LENGTH)
                                           (alength spki))
     :private (.getPrivate kp)}))

(defn raw->public
  "Reconstruct an X25519 PublicKey from the raw 32-byte little-endian
  u-coordinate (RFC 7748 wire form)."
  [^bytes raw]
  (let [u (BigInteger. 1 (byte-array (reverse raw)))]
    (.generatePublic (KeyFactory/getInstance "X25519")
                     (XECPublicKeySpec. NamedParameterSpec/X25519 u))))

(defn derive-shared
  "The X25519 shared secret with peer-raw (32B raw peer public key). Throws
  on an all-zero shared secret."
  ^bytes [^bytes peer-raw ^java.security.PrivateKey priv]
  (let [ka (KeyAgreement/getInstance "X25519")]
    (.init ka priv)
    (.doPhase ka (raw->public peer-raw) true)
    (let [shared (.generateSecret ka)]
      (when (every? zero? shared)
        (throw (ex-info "RICE: all-zero shared secret" {})))
      shared)))

;; ---------------------------------------------------------------------------
;; HKDF-SHA256 (RFC 5869): extract with salt = ClientNonce || ServerNonce,
;; expand with the profile info string.
;; ---------------------------------------------------------------------------

(defn- hmac-sha256 ^bytes [^bytes key ^bytes data]
  (let [mac (Mac/getInstance "HmacSHA256")]
    (.init mac (SecretKeySpec. key "HmacSHA256"))
    (.doFinal mac data)))

(defn hkdf-derive
  ^bytes [^bytes shared ^bytes client-nonce ^bytes server-nonce ^String info length]
  (let [prk (hmac-sha256 (tlv/cat-bytes client-nonce server-nonce) shared)
        t1 (hmac-sha256 prk (tlv/cat-bytes (tlv/utf8 info) (byte-array [1])))]
    (java.util.Arrays/copyOf t1 (int length))))

(defn hkdf-derive-key
  "The 32-byte AEAD key."
  ^bytes [^bytes shared ^bytes client-nonce ^bytes server-nonce]
  (hkdf-derive shared client-nonce server-nonce profile/HKDF-INFO-KEY
               profile/DERIVED-KEY-LENGTH))

(defn hkdf-derive-nonce
  "The fixed 12-byte GCM nonce."
  ^bytes [^bytes shared ^bytes client-nonce ^bytes server-nonce]
  (hkdf-derive shared client-nonce server-nonce profile/HKDF-INFO-NONCE
               profile/GCM-NONCE-LENGTH))

;; ---------------------------------------------------------------------------
;; AES-256-GCM
;; ---------------------------------------------------------------------------

(defn aes-gcm-encrypt
  "ciphertext || tag(16B)."
  ^bytes [^bytes key ^bytes nonce aad ^bytes plaintext]
  (let [c (Cipher/getInstance "AES/GCM/NoPadding")]
    (.init c Cipher/ENCRYPT_MODE (SecretKeySpec. key "AES")
           (GCMParameterSpec. 128 nonce))
    (when aad (.updateAAD c ^bytes aad))
    (.doFinal c plaintext)))

(defn aes-gcm-decrypt
  "Decrypt ciphertext || tag(16B); throws on a bad tag."
  ^bytes [^bytes key ^bytes nonce aad ^bytes ct-and-tag]
  (try
    (let [c (Cipher/getInstance "AES/GCM/NoPadding")]
      (.init c Cipher/DECRYPT_MODE (SecretKeySpec. key "AES")
             (GCMParameterSpec. 128 nonce))
      (when aad (.updateAAD c ^bytes aad))
      (.doFinal c ct-and-tag))
    (catch javax.crypto.AEADBadTagException _
      (throw (ex-info "RICE: AES-GCM decrypt failed (bad tag or tampered)" {})))))

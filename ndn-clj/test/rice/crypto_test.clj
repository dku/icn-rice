(ns rice.crypto-test
  (:require [clojure.test :refer [deftest is testing]]
            [icn-clj.tlv :as tlv]
            [rice.crypto :as crypto]))

(deftest x25519-agreement
  (let [alice (crypto/generate-ecdh-keypair)
        bob (crypto/generate-ecdh-keypair)]
    (testing "both sides derive the same 32-byte shared secret"
      (let [a (crypto/derive-shared (:public bob) (:private alice))
            b (crypto/derive-shared (:public alice) (:private bob))]
        (is (= 32 (alength a)))
        (is (java.util.Arrays/equals a b))
        (is (not (every? zero? a)))))
    (testing "a third party derives a different secret"
      (let [mallory (crypto/generate-ecdh-keypair)
            a (crypto/derive-shared (:public bob) (:private alice))
            m (crypto/derive-shared (:public bob) (:private mallory))]
        (is (not (java.util.Arrays/equals a m)))))))

;; HKDF-SHA256 vectors computed independently (Python hmac+hashlib).
(deftest hkdf-vectors
  (let [shared (byte-array (range 32))
        client-nonce (byte-array (range 16))
        server-nonce (byte-array (range 16 32))]
    (is (= "9fe31cc3ec540123aa468b1f2045c2dd5c21e4a122fb11f84fa3ef77f3efc83a"
           (tlv/bytes->hex (crypto/hkdf-derive-key shared client-nonce server-nonce))))
    (is (= "852607c29eda276b0e4361fd"
           (tlv/bytes->hex (crypto/hkdf-derive-nonce shared client-nonce server-nonce))))
    (testing "different nonces derive different keys"
      (is (not= (tlv/bytes->hex (crypto/hkdf-derive-key shared client-nonce server-nonce))
                (tlv/bytes->hex (crypto/hkdf-derive-key
                                 shared server-nonce client-nonce)))))))

(deftest aes-gcm-roundtrip
  (let [key (byte-array (range 32))
        nonce (byte-array (range 12))
        plaintext (tlv/utf8 "RICE parameters")
        ct (crypto/aes-gcm-encrypt key nonce nil plaintext)]
    (testing "ciphertext is plaintext length + 16-byte tag"
      (is (= (+ (alength plaintext) 16) (alength ct))))
    (testing "round trip"
      (is (java.util.Arrays/equals plaintext
                                   (crypto/aes-gcm-decrypt key nonce nil ct))))
    (testing "tampering the tag fails"
      (let [tampered (byte-array ct)]
        (aset tampered (dec (alength tampered))
              (unchecked-byte (bit-xor (aget tampered (dec (alength tampered))) 1)))
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"AES-GCM"
                              (crypto/aes-gcm-decrypt key nonce nil tampered)))))
    (testing "tampering the ciphertext fails"
      (let [tampered (byte-array ct)]
        (aset tampered 0 (unchecked-byte (bit-xor (aget tampered 0) 1)))
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"AES-GCM"
                              (crypto/aes-gcm-decrypt key nonce nil tampered)))))
    (testing "wrong key fails"
      (let [other-key (byte-array 32)]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"AES-GCM"
                              (crypto/aes-gcm-decrypt other-key nonce nil ct)))))
    (testing "AAD is enforced"
      (let [ct-aad (crypto/aes-gcm-encrypt key nonce (tlv/utf8 "aad") plaintext)]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"AES-GCM"
                              (crypto/aes-gcm-decrypt key nonce (tlv/utf8 "other")
                                                      ct-aad)))
        (is (java.util.Arrays/equals
             plaintext
             (crypto/aes-gcm-decrypt key nonce (tlv/utf8 "aad") ct-aad)))))))

(ns rice.profile-test
  (:require [clojure.test :refer [deftest is testing]]
            [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.reflexive :as rf]
            [rice.profile :as profile]))

;; Wire vectors computed independently (Python struct/base64), pinning
;; byte-compatibility with the ndn-cxx and ndn-go encoders.

(def nonce-00-0f (byte-array (range 16)))
(def key-ff-e0 (byte-array (map #(- 255 %) (range 32))))

(deftest handshake-record-roundtrip
  (testing "with ECDH key"
    (let [record {:flags profile/FLAG-ECDH
                  :client-nonce nonce-00-0f
                  :client-key key-ff-e0}
          wire (profile/encode-handshake-record record)]
      (is (= (+ 2 16 32) (alength wire)))
      (is (= "0101000102030405060708090a0b0c0d0e0ffffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0"
             (tlv/bytes->hex wire)))
      (let [decoded (profile/decode-handshake-record wire)]
        (is (= profile/FLAG-ECDH (:flags decoded)))
        (is (java.util.Arrays/equals nonce-00-0f (:client-nonce decoded)))
        (is (java.util.Arrays/equals key-ff-e0 (:client-key decoded))))))
  (testing "without ECDH key"
    (let [record {:flags 0 :client-nonce nonce-00-0f}
          wire (profile/encode-handshake-record record)]
      (is (= (+ 2 16) (alength wire)))
      (is (= "0100000102030405060708090a0b0c0d0e0f" (tlv/bytes->hex wire)))
      (let [decoded (profile/decode-handshake-record wire)]
        (is (= 0 (:flags decoded)))
        (is (nil? (:client-key decoded))))))
  (testing "bad version is rejected"
    (is (nil? (profile/decode-handshake-record (byte-array [0x99 0x00 0x01]))))))

(deftest i2-record-roundtrip
  (let [record {:flags profile/FLAG-ECDH
                :server-nonce (byte-array (range 16 32))
                :server-key (byte-array (range 32))}
        wire (profile/encode-i2-record record)]
    (is (= "0101101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
           (tlv/bytes->hex wire)))
    (let [decoded (profile/decode-i2-record wire)]
      (is (java.util.Arrays/equals (:server-nonce record) (:server-nonce decoded)))
      (is (java.util.Arrays/equals (:server-key record) (:server-key decoded))))))

(deftest d2-content-roundtrip
  (let [params [{:key "input" :value (tlv/utf8 "hello")}
                {:key "iterations" :value (tlv/utf8 "100")}]
        wire (profile/encode-d2-content 0 params)]
    (is (= "010005696e7075740000000568656c6c6f0a697465726174696f6e7300000003313030"
           (tlv/bytes->hex wire)))
    (let [[flags decoded] (profile/decode-d2-content wire)]
      (is (= 0 flags))
      (is (= ["input" "iterations"] (map :key decoded)))
      (is (= ["hello" "100"] (map #(tlv/utf8-str (:value %)) decoded))))))

(deftest d1-payload-roundtrip
  (let [payload {:flags 0
                 :thunk-name (name/from-uri "/rice/inv-42")
                 :estimate-ms 1234
                 :token (byte-array [0xAA 0xBB 0xCC])}
        wire (profile/encode-d1-payload payload)]
    (is (= "01000010070e0804726963650806696e762d343200000000000004d20003aabbcc"
           (tlv/bytes->hex wire)))
    (let [decoded (profile/decode-d1-payload wire)]
      (is (= 0 (:flags decoded)))
      (is (= "/rice/inv-42" (name/uri (:thunk-name decoded))))
      (is (= 1234 (:estimate-ms decoded)))
      (is (java.util.Arrays/equals (byte-array [0xAA 0xBB 0xCC]) (:token decoded))))))

(deftest thunk-update-roundtrip
  (let [wire (profile/encode-thunk-update {:estimate-ms 4711})]
    (is (= "010000000000001267" (tlv/bytes->hex wire)))
    (is (= 4711 (:estimate-ms (profile/decode-thunk-update wire))))))

(deftest base64url
  (let [data (byte-array [0xfb 0xff 0x00 0x01 0x10])
        text (profile/b64url-encode data)]
    (is (= "-_8AARA" text))
    (is (java.util.Arrays/equals data (profile/b64url-decode text)))))

(deftest naming
  (let [rnp (byte-array (range 1 17))
        record {:flags profile/FLAG-ECDH
                :client-nonce nonce-00-0f
                :client-key key-ff-e0}
        i1 (profile/make-i1-name (name/from-uri "/rice/demo/compute") record rnp)]
    (testing "I1 name shape"
      (is (rf/trigger-name? i1))
      (is (java.util.Arrays/equals rnp (rf/trailing-rnp i1)))
      (is (= "/rice/demo/compute" (name/uri (subvec i1 0 (- (count i1) 2)))))
      (is (.startsWith (tlv/utf8-str (nth i1 (- (count i1) 2))) "h=")))
    (testing "I1 name parsing"
      (let [{:keys [record rnp method-prefix]} (profile/parse-i1-name i1)]
        (is (java.util.Arrays/equals (:client-key record) key-ff-e0))
        (is (java.util.Arrays/equals (:client-nonce record) nonce-00-0f))
        (is (java.util.Arrays/equals rnp (byte-array (range 1 17))))
        (is (= "/rice/demo/compute" (name/uri method-prefix)))))
    (testing "I2 name shape"
      (let [i2 (profile/make-i2-name (rf/rnc rnp))]
        (is (rf/reflexive-name? i2))
        (is (= "i2" (tlv/utf8-str (second i2))))))
    (testing "a plain method name does not parse as I1"
      (is (nil? (profile/parse-i1-name (name/from-uri "/rice/demo/compute")))))))

(deftest thunk-names
  (let [thunk (name/from-uri "/rice/demo/thunk/inv-7")]
    (testing "no token: name unchanged"
      (is (= "/rice/demo/thunk/inv-7"
             (name/uri (profile/make-thunk-interest-name thunk (byte-array 0))))))
    (testing "with token: t= component appended and stripped"
      (let [token (byte-array [0xAA 0xBB 0xCC])
            full (profile/make-thunk-interest-name thunk token)]
        (is (= (count thunk) (dec (count full))))
        (is (.startsWith (tlv/utf8-str (peek full)) "t="))
        (is (= "/rice/demo/thunk/inv-7" (name/uri (profile/strip-thunk-token full))))
        (is (= "/rice/demo/thunk/inv-7" (name/uri (profile/strip-thunk-token thunk))))))))

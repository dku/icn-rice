(ns rice.rice-test
  (:require [clojure.test :refer [deftest is testing]]
            [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.packet :as pkt]
            [icn-clj.lp :as lp]
            [icn-clj.face.udp :as udp]
            [icn-clj.reflexive :as rf]
            [rice.client :as client]
            [rice.server :as server]
            [rice.profile :as profile])
  (:import [java.security MessageDigest]))

(defn- compute-handler
  "The demo compute method: sha256 of the concatenated keys+values, plus the
  parameter count."
  [params]
  (let [md (MessageDigest/getInstance "SHA-256")]
    (doseq [{:keys [key value]} params]
      (.update md (.getBytes ^String key "UTF-8"))
      (.update md ^bytes value))
    (tlv/utf8 (format "sha256=%s params=%d" (tlv/bytes->hex (.digest md))
                      (count params)))))

(defn- expected-result [params]
  (compute-handler params))

(deftest udp-loopback-exchange-with-ecdh
  (let [psock (udp/open 0)
        pport (udp/port psock)
        log-lines (atom [])
        server-fut (future
                     (server/serve!
                      {:socket psock}
                      {:method-prefix (name/from-uri "/rice/demo/compute")
                       :thunk-prefix (name/from-uri "/rice/demo/thunk")
                       :compute-delay-ms 300
                       :handler compute-handler
                       :log #(swap! log-lines conj %)}))
        csock (udp/open 0)
        params [{:key "input" :value (tlv/utf8 "hello")}
                {:key "iterations" :value (tlv/utf8 "100")}]
        result (client/invoke!
                {:socket csock :host "127.0.0.1" :port pport}
                {:method-prefix (name/from-uri "/rice/demo/compute")
                 :params params
                 :ecdh? true
                 :timeout-ms 1000
                 :retx 2
                 :max-retries 30})]
    (try
      (testing "the invocation completes with the computed result"
        (is (:ok result))
        (is (= (tlv/utf8-str (expected-result params))
               (tlv/utf8-str (:content result)))))
      (testing "the server decrypted the handshake-secret parameters"
        (is (some #(.startsWith ^String % "RICE-SERVER: decrypted parameters")
                  @log-lines))
        (is (some #(.startsWith ^String % "RICE-SERVER: param input")
                  @log-lines)))
      (testing "the thunk update path was exercised (not ready before ready)"
        (is (some #(= % "RICE-SERVER: not ready, estimate update sent") @log-lines))
        (is (some #(.startsWith ^String % "RICE-SERVER: result served") @log-lines)))
      (finally
        (udp/close! psock)
        (try (deref server-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))
        (udp/close! csock)))))

(deftest udp-loopback-exchange-plaintext-params
  (let [psock (udp/open 0)
        pport (udp/port psock)
        server-fut (future
                     (server/serve!
                      {:socket psock}
                      {:method-prefix (name/from-uri "/rice/demo/compute")
                       :thunk-prefix (name/from-uri "/rice/demo/thunk")
                       :compute-delay-ms 100
                       :handler compute-handler}))
        csock (udp/open 0)
        params [{:key "input" :value (tlv/utf8 "plain")}]
        result (client/invoke!
                {:socket csock :host "127.0.0.1" :port pport}
                {:method-prefix (name/from-uri "/rice/demo/compute")
                 :params params
                 :ecdh? false   ; plaintext D2
                 :timeout-ms 1000
                 :retx 2
                 :max-retries 30})]
    (try
      (is (:ok result))
      (is (= (tlv/utf8-str (expected-result params))
             (tlv/utf8-str (:content result))))
      (finally
        (udp/close! psock)
        (try (deref server-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))
        (udp/close! csock)))))

(deftest unauthorized-d2-is-dropped
  (let [psock (udp/open 0)
        pport (udp/port psock)
        server-fut (future
                     (server/serve!
                      {:socket psock}
                      {:method-prefix (name/from-uri "/rice/demo/compute")
                       :thunk-prefix (name/from-uri "/rice/demo/thunk")
                       :compute-delay-ms 100
                       :handler compute-handler
                       :auth? (constantly false)}))
        csock (udp/open 0)]
    (try
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"I1 unanswered"
                            (client/invoke!
                             {:socket csock :host "127.0.0.1" :port pport}
                             {:method-prefix (name/from-uri "/rice/demo/compute")
                              :params [{:key "input" :value (tlv/utf8 "x")}]
                              :ecdh? true
                              :timeout-ms 300
                              :retx 0})))
      (finally
        (udp/close! psock)
        (try (deref server-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))
        (udp/close! csock)))))

(deftest server-accepts-lp-wrapped-i1
  ;; NDNd's UDP faces deliver LP-wrapped packets; the server must unwrap.
  (let [psock (udp/open 0)
        pport (udp/port psock)
        server-fut (future
                     (server/serve!
                      {:socket psock}
                      {:method-prefix (name/from-uri "/rice/demo/compute")
                       :thunk-prefix (name/from-uri "/rice/demo/thunk")
                       :timeout-ms 2000}))
        csock (udp/open 0)
        rnp (rf/rnp!)
        record {:flags profile/FLAG-ECDH
                :client-nonce (byte-array (range 16))
                :client-key (byte-array (range 32))}
        i1 (pkt/encode-interest
            {:name (profile/make-i1-name (name/from-uri "/rice/demo/compute")
                                         record rnp)
             :lifetime 2000})]
    (try
      (udp/send! csock (lp/wrap i1) "127.0.0.1" pport)
      (.setSoTimeout csock 2000)
      (let [{:keys [payload]} (udp/receive! csock)
            iname (rf/interest-name-typed payload)]
        (is iname)
        (is (rf/reflexive-name? iname))
        (is (java.util.Arrays/equals rnp (rf/leading-rnp iname)))
        (let [parsed (pkt/parse-interest (lp/unwrap payload))]
          (is (profile/decode-i2-record (:params parsed)))))
      (finally
        (udp/close! psock)
        (try (deref server-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))
        (udp/close! csock)))))

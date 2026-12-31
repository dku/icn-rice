(ns rice.server
  "RICE server (NDN-RICE/1): answer I1 Trigger Interests, run the
  reverse-path handshake, execute the method, and serve the thunk.

  serve! allocates no per-client state before receiving the client's D2
  (draft Section 4, SYN-flood protection). Runs over any icn-clj transport:
  a stream face, or a UDP socket (replies go to each datagram's source)."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.packet :as pkt]
            [icn-clj.lp :as lp]
            [icn-clj.reflexive :as rf]
            [icn-clj.face.udp :as udp]
            [icn-clj.face.stream :as stream]
            [rice.profile :as profile]
            [rice.crypto :as crypto])
  (:import [java.net DatagramSocket SocketException SocketTimeoutException]
           [java.security MessageDigest SecureRandom]
           [java.io EOFException]
           [java.nio.channels ClosedChannelException]))

(defn- transport-send! [t ^bytes data & [host port]]
  (if-let [face (:face t)]
    (stream/send! face data)
    (udp/send! ^DatagramSocket (:socket t) data
               (or host (:host t)) (int (or port (:port t))))))

(defn- transport-recv!
  [t timeout-ms]
  (if-let [face (:face t)]
    (let [face (stream/set-timeout! face timeout-ms)]
      (try
        (if-let [p (stream/receive! face)]
          {:payload p}
          {:closed true})
        (catch SocketTimeoutException _ nil)
        (catch EOFException _ {:closed true})
        (catch ClosedChannelException _ {:closed true})))
    (let [sock ^DatagramSocket (:socket t)]
      (.setSoTimeout sock (int timeout-ms))
      (try
        (udp/receive! sock)
        (catch SocketTimeoutException _ nil)
        (catch SocketException _ {:closed true})))))

(defn- closed? [recv] (:closed recv))

(defn- random-bytes ^bytes [n]
  (let [b (byte-array n)]
    (.nextBytes (SecureRandom.) b)
    b))

(defn- sha256 ^bytes [^bytes b]
  (.digest (MessageDigest/getInstance "SHA-256") b))

(defn- i2-digest-component
  "The ParamsSha256DigestComponent appended to I2 names: SHA-256 of the full
  ApplicationParameters TLV block (type + length + value), as the NDNd engine
  computes it."
  [^bytes app-params]
  {:type 2 :value (sha256 (tlv/tlv pkt/APP-PARAMS app-params))})

(defn serve!
  "Serve the RICE method and thunk on one transport until EOF, socket close,
  or :stop?.

  opts:
    :method-prefix    components of the method (required)
    :thunk-prefix     components under which thunks are served (required)
    :compute-delay-ms how long a result takes (default 800)
    :handler          (fn [params] result-bytes); params = [{:key :value}]
    :auth?            (fn [parsed-d2-data] bool) D2 authorization policy
                      (default: accept everything)
    :log              (fn [msg]) event tracer (default: silent)
    :stop?            (fn [] truthy stops the loop)
    :timeout-ms       per-packet receive timeout (default 2000)"
  [transport {:keys [method-prefix thunk-prefix compute-delay-ms handler
                     auth? log stop? timeout-ms]
              :or {compute-delay-ms 800 timeout-ms 2000}}]
  (let [log! (or log (fn [_] nil))
        method-b (mapv #(if (bytes? %) % (tlv/utf8 (str %))) method-prefix)
        thunk-b (mapv #(if (bytes? %) % (tlv/utf8 (str %))) thunk-prefix)
        pending (atom {})   ; rnp hex -> {:i1-name components :secret map}
        sessions (atom {})  ; uri(thunk) -> {:thunk-name :ready? atom :result atom}
        counter (atom 0)
        d1-estimate #(max 1 (quot compute-delay-ms 2))
        update-estimate #(max 1 (quot compute-delay-ms 3))

        on-i1 (fn [typed host port]
                (when-let [{:keys [record rnp rnp-component method-prefix]}
                           (profile/parse-i1-name typed)]
                  (when (name/prefix-of? method-b method-prefix)
                    (log! (str "RICE-SERVER: received I1 " (rf/uri typed)))
                    (let [server-nonce (random-bytes profile/NONCE-LENGTH)
                          pair (when (:client-key record)
                                 (crypto/generate-ecdh-keypair))
                          i2-record {:flags (if pair profile/FLAG-ECDH 0)
                                     :server-nonce server-nonce
                                     :server-key (:public pair)}
                          shared (when pair
                                   (crypto/derive-shared (:client-key record)
                                                         (:private pair)))
                          secret (when shared
                                   {:key (crypto/hkdf-derive-key
                                          shared (:client-nonce record)
                                          server-nonce)
                                    :nonce (crypto/hkdf-derive-nonce
                                            shared (:client-nonce record)
                                            server-nonce)})
                          app-params (profile/encode-i2-record i2-record)
                          i2-name (conj (profile/make-i2-name rnp-component)
                                        (i2-digest-component app-params))
                          i2 (pkt/encode-interest {:name i2-name
                                                   :params app-params
                                                   :lifetime 2000})]
                      (swap! pending assoc (tlv/bytes->hex rnp)
                             {:i1-name (vec typed) :secret secret})
                      (transport-send! transport i2 host port)
                      (log! (str "RICE-SERVER: sending I2 " (rf/uri i2-name)))))))

        ;; ---- D2: decrypt/parse params, allocate the session, send D1,
        ;;       start the computation ----
        parse-and-run! (fn [parsed i1-name secret host port]
                         (let [^bytes wire (:content parsed)
                               [flags params]
                               (if (and (>= (alength wire) 2)
                                        (pos? (bit-and (aget wire 1)
                                                       profile/FLAG-ENCRYPTED-PARAMS)))
                                 (if secret
                                   (try
                                     (let [plain (crypto/aes-gcm-decrypt
                                                  (:key secret) (:nonce secret) nil
                                                  (java.util.Arrays/copyOfRange
                                                   wire 2 (alength wire)))]
                                       (log! "RICE-SERVER: decrypted parameters with the handshake secret")
                                       (or (profile/decode-d2-content plain)
                                           (do (log! "RICE-SERVER: invalid decrypted D2 payload")
                                               nil)))
                                     (catch clojure.lang.ExceptionInfo e
                                       (log! (str "RICE-SERVER: D2 decryption failed: "
                                                  (.getMessage e)))
                                       nil))
                                   (do (log! "RICE-SERVER: encrypted params but no shared secret, dropping")
                                       nil))
                                 (or (profile/decode-d2-content wire)
                                     (do (log! "RICE-SERVER: invalid D2 payload")
                                         nil)))]
                           (when (and flags params)
                             (doseq [{:keys [key value]} params]
                               (log! (str "RICE-SERVER: param " key
                                          " (" (alength value) " bytes)")))
                             ;; Allocate the session and start the computation.
                             (let [n (swap! counter inc)
                                   thunk-name (conj thunk-b (tlv/utf8 (str "inv-" n)))
                                   session {:thunk-name thunk-name
                                            :token (byte-array 0)
                                            :ready? (atom false)
                                            :result (atom nil)}
                                   d1 (pkt/build-data
                                       {:name i1-name
                                        :meta {:content-type 0}
                                        :content (profile/encode-d1-payload
                                                  {:flags 0
                                                   :thunk-name thunk-name
                                                   :estimate-ms (d1-estimate)
                                                   :token (byte-array 0)})
                                        :signer (rf/sha256-signer)})]
                               (swap! sessions assoc (name/uri thunk-name) session)
                               (transport-send! transport d1 host port)
                               (log! (str "RICE-SERVER: sent D1, thunk = "
                                          (rf/uri thunk-name)))
                               (future
                                 (when handler
                                   (reset! (:result session) (handler params)))
                                 (Thread/sleep compute-delay-ms)
                                 (reset! (:ready? session) true)
                                 (log! (str "RICE-SERVER: computation finished for "
                                            (rf/uri thunk-name))))))))

        on-d2 (fn [dname payload host port]
                (when-let [rnp (rf/leading-rnp dname)]
                  (let [{:keys [i1-name secret]}
                        (get @pending (tlv/bytes->hex rnp))]
                    (when i1-name
                      (log! "RICE-SERVER: received D2")
                      (let [parsed (pkt/parse-data (lp/unwrap payload))]
                        (if (and (or (nil? auth?) (auth? parsed))
                                 (parse-and-run! parsed i1-name secret host port))
                          nil
                          (log! "RICE-SERVER: D2 not authorized, dropping")))))))

        on-thunk (fn [typed host port]
                   (log! (str "RICE-SERVER: thunk interest " (rf/uri typed)))
                   (let [base (profile/strip-thunk-token typed)
                         session (when (name/prefix-of? thunk-b base)
                                   (get @sessions (name/uri base)))]
                     (cond
                       (nil? session)
                       (log! "RICE-SERVER: unknown thunk, ignoring")

                       @(:ready? session)
                       (do
                         (transport-send!
                          transport
                          (pkt/build-data
                           {:name (vec typed)
                            :meta {:content-type 0 :freshness 0}
                            :content @(:result session)
                            :signer (rf/sha256-signer)})
                          host port)
                         (log! (str "RICE-SERVER: result served for "
                                    (rf/uri base))))

                       :else
                       (do
                         (transport-send!
                          transport
                          (pkt/build-data
                           {:name (vec typed)
                            :meta {:content-type profile/CONTENT-TYPE-THUNK-UPDATE
                                   :freshness 0}
                            :content (profile/encode-thunk-update
                                      {:estimate-ms (update-estimate)})
                            :signer (rf/sha256-signer)})
                          host port)
                         (log! "RICE-SERVER: not ready, estimate update sent")))))]

    (log! (str "RICE-SERVER: registered " (name/uri method-prefix)
               " and " (name/uri thunk-prefix)))
    (loop []
      (if (and stop? (stop?))
        nil
        (let [recv (transport-recv! transport timeout-ms)]
          (cond
            (closed? recv) nil
            (nil? recv) (recur)
            :else
            (let [payload (:payload recv)
                  host (:host recv)
                  port (:port recv)]
              (if-let [iname (rf/interest-name-typed payload)]
                (if (rf/trigger-name? iname)
                  (on-i1 iname host port)
                  (on-thunk iname host port))
                (when-let [dname (rf/data-name-typed payload)]
                  (on-d2 dname payload host port)))
              (recur))))))))

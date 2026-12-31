(ns rice.client
  "RICE client (NDN-RICE/1): run the 4-way handshake and retrieve the thunk.

  invoke! sends I1 (a Trigger Interest whose name ends with the RNP),
  answers the server's I2 Reflexive Interest with the D2 Data carrying the
  parameters (optionally AEAD-encrypted with the secret derived in this
  handshake), receives D1 with the thunk name, and polls the thunk until the
  result arrives. Runs over any icn-clj transport: a stream face, or a UDP
  socket (a direct server, or a forwarder with Reflexive Forwarding)."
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
           [java.security SecureRandom]
           [java.io EOFException]
           [java.nio.channels ClosedChannelException]))

;; ---------------------------------------------------------------------------
;; Transport abstraction (stream face or UDP socket)
;; ---------------------------------------------------------------------------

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

;; ---------------------------------------------------------------------------
;; D2 construction
;; ---------------------------------------------------------------------------

(defn- build-d2
  ^bytes [i2-name params secret]
  (let [content (if secret
                  (let [plain (profile/encode-d2-content 0 params)
                        ct (crypto/aes-gcm-encrypt (:key secret)
                                                   (:nonce secret) nil plain)]
                    (tlv/cat-bytes
                     (byte-array [profile/PROFILE-VERSION
                                  (unchecked-byte profile/FLAG-ENCRYPTED-PARAMS)])
                     ct))
                  (profile/encode-d2-content 0 params))]
    (pkt/build-data {:name i2-name
                     :meta {:content-type 0}
                     :content content
                     :signer (rf/sha256-signer)})))

;; ---------------------------------------------------------------------------
;; invoke!
;; ---------------------------------------------------------------------------

(defn invoke!
  "Run a RICE invocation.

  transport: {:face face} (stream face) or {:socket sock :host h :port p}
  (UDP; a direct server or a forwarder).
  opts:
    :method-prefix  components of the method (required)
    :params         [{:key string :value bytes}] (default [{:key \"input\"
                    :value \"hello\"}])
    :ecdh?          exchange X25519 keys and AEAD-encrypt the D2 parameters
                    (default true)
    :max-retries    thunk poll retries (default 20)
    :timeout-ms     per-attempt timeout for the handshake (default 4000)
    :retx           I1 retransmissions (default 2)
    :log            (fn [msg]) event tracer (default: silent)

  Returns {:ok bool, :content bytes, :thunk-name components, :error string}."
  [transport {:keys [method-prefix params ecdh? max-retries timeout-ms retx
                     log]
              :or {params [{:key "input" :value (tlv/utf8 "hello")}]
                   ecdh? true max-retries 20 timeout-ms 4000 retx 2}}]
  (let [log! (or log (fn [_] nil))
        rnp (rf/rnp!)
        nonce (random-bytes profile/NONCE-LENGTH)
        pair (when ecdh? (crypto/generate-ecdh-keypair))
        record {:flags (if ecdh? profile/FLAG-ECDH 0)
                :client-nonce nonce
                :client-key (:public pair)}
        i1-name (profile/make-i1-name method-prefix record rnp)
        i1 (pkt/encode-interest {:name i1-name :lifetime 4000})
        deadline! (fn []
                    (throw (ex-info "RICE: I1 unanswered (server gone?)"
                                    {:i1-name i1-name})))
        finish (fn [result]
                 (when (:ok result)
                   (log! (str "RICE-CLIENT: done, result="
                              (pr-str (tlv/utf8-str (:content result))))))
                 result)]
    (log! (str "RICE-CLIENT: sending I1 " (rf/uri i1-name)))
    (transport-send! transport i1)

    ;; ---- handshake: answer I2 with D2, collect D1 ----
    (let [{:keys [d1-payload]} 
          (loop [sent 1 state {:i2-name nil :secret nil :d2-sent? false
                               :d1-payload nil}]
            (if-let [recv (transport-recv! transport timeout-ms)]
              (if (closed? recv)
                (deadline!)
                (let [payload (:payload recv)
                      iname (rf/interest-name-typed payload)
                      dname (rf/data-name-typed payload)]
                  (cond
                    ;; I2: a Reflexive Interest carrying the I2Record
                    (and iname (rf/reflexive-name? iname)
                         (seq (:params (pkt/parse-interest (lp/unwrap payload)))))
                    (let [parsed (pkt/parse-interest (lp/unwrap payload))
                          i2-record (profile/decode-i2-record (:params parsed))]
                      (if-not i2-record
                        (do (log! "RICE-CLIENT: invalid I2 handshake record")
                            (recur sent state))
                        (let [secret
                              (when (and (:server-key i2-record) pair)
                                (let [shared (crypto/derive-shared
                                              (:server-key i2-record) (:private pair))]
                                  (log! "RICE-CLIENT: shared secret derived")
                                  {:key (crypto/hkdf-derive-key
                                         shared nonce (:server-nonce i2-record))
                                   :nonce (crypto/hkdf-derive-nonce
                                           shared nonce (:server-nonce i2-record))}))]
                          (log! (str "RICE-CLIENT: received I2 " (rf/uri iname)))
                          (transport-send! transport
                                           (build-d2 iname params secret)
                                           (:host recv) (:port recv))
                          (log! (if secret
                                  "RICE-CLIENT: sending D2 (encrypted params)"
                                  "RICE-CLIENT: sending D2 (plaintext params)"))
                          (recur sent (assoc state :i2-name iname
                                              :secret secret :d2-sent? true)))))

                    ;; D1: Trigger Data answering I1
                    (and dname (rf/names=? dname i1-name))
                    (let [parsed (pkt/parse-data (lp/unwrap payload))
                          d1 (profile/decode-d1-payload (:content parsed))]
                      (if-not d1
                        (do (log! "RICE-CLIENT: invalid D1 payload")
                            (recur sent state))
                        (do
                          (log! (str "RICE-CLIENT: received D1, thunk="
                                     (rf/uri (:thunk-name d1))
                                     " estimate=" (:estimate-ms d1) "ms"))
                          (if (:d2-sent? state)
                            {:d1-payload d1}
                            (recur sent (assoc state :d1-payload d1))))))

                    :else
                    (recur sent state))))
              (if (< sent (inc retx))
                (do (transport-send! transport i1)
                    (recur (inc sent) state))
                (deadline!))))]
      (if (nil? d1-payload)
        (finish {:ok false :error "RICE: handshake incomplete"})
        (let [{:keys [thunk-name estimate-ms token]} d1-payload]
          ;; ---- poll the thunk ----
          (loop [retries-left max-retries]
            (if (<= retries-left 0)
              (finish {:ok false :thunk-name thunk-name
                       :error "thunk retrieval retries exhausted"})
              (let [poll-name (profile/make-thunk-interest-name thunk-name token)
                    poll (pkt/encode-interest
                          {:name poll-name :must-be-fresh? true :lifetime 2000})]
                (log! (str "RICE-CLIENT: polling thunk " (rf/uri poll-name)))
                (transport-send! transport poll)
                (if-let [recv (transport-recv! transport 2000)]
                  (if (closed? recv)
                    (finish {:ok false :thunk-name thunk-name
                             :error "face closed during thunk poll"})
                    (let [payload (:payload recv)
                          dname (rf/data-name-typed payload)]
                      (if (and dname (rf/names=? dname poll-name))
                        (let [parsed (pkt/parse-data (lp/unwrap payload))
                              content-type (:content-type (:meta parsed))]
                          (if (= profile/CONTENT-TYPE-THUNK-UPDATE content-type)
                            (if-let [update (profile/decode-thunk-update
                                             (:content parsed))]
                              (let [wait (max 1 (:estimate-ms update))]
                                (log! (str "RICE-CLIENT: thunk not ready yet, retry in "
                                           wait "ms"))
                                (Thread/sleep wait)
                                (recur (dec retries-left)))
                              (finish {:ok false :thunk-name thunk-name
                                       :error "invalid thunk update"}))
                            (finish {:ok true :thunk-name thunk-name
                                     :content (:content parsed)})))
                        (recur (dec retries-left)))))
                  (do (Thread/sleep 500)
                      (recur (dec retries-left))))))))))))

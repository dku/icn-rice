(ns rice-server
  "RICE demo server (NDN-RICE/1): serves the \"compute\" method under
  /rice/demo/compute and thunks under /rice/demo/thunk.

  Usage:  clojure -M:rice-server [bind-port] [compute-delay-ms]

  The interop script registers the server with the forwarder:
    ndnd fw route-add prefix=/rice face=udp4://127.0.0.1:<port>

  Mirrors the Go cmd/rice-server: compute concatenates each parameter's
  key and value, returns sha256=<hex> params=<n> after the delay."
  (:require [icn-clj.name :as name]
            [icn-clj.tlv :as tlv]
            [icn-clj.face.udp :as udp]
            [rice.server :as server])
  (:import [java.security MessageDigest])
  (:gen-class))

(defn print-line [s]
  (println s)
  (flush))

(defn compute-handler [params]
  (let [md (MessageDigest/getInstance "SHA-256")]
    (doseq [{:keys [key value]} params]
      (.update md (.getBytes ^String key "UTF-8"))
      (.update md ^bytes value))
    (tlv/utf8 (format "sha256=%s params=%d" (tlv/bytes->hex (.digest md))
                      (count params)))))

(defn -main [& args]
  (let [port (Long/parseLong (or (first args) "16368"))
        delay-ms (Long/parseLong (or (second args) "800"))
        sock (udp/open port)]
    (print-line "RICE-SERVER-READY")
    (server/serve!
     {:socket sock}
     {:method-prefix (name/from-uri "/rice/demo/compute")
      :thunk-prefix (name/from-uri "/rice/demo/thunk")
      :compute-delay-ms delay-ms
      :handler compute-handler
      :auth? (fn [_] true)   ; demo policy: accept any well-formed signed D2
      :log (fn [msg]
             (when (.startsWith ^String msg "RICE-SERVER")
               (print-line msg)))})))

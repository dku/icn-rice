(ns rice-client
  "RICE demo client (NDN-RICE/1): invokes the \"compute\" method and prints
  the result.

  Usage:  clojure -M:rice-client [forwarder-host] [forwarder-port]
              [method-prefix] [key=value ...]

  Mirrors the Go cmd/rice-client: parameters after the method prefix are
  key=value pairs (a bare key has an empty value); the default is
  input=hello. Exits 0 with RESULT: <content> on success."
  (:require [icn-clj.name :as name]
            [icn-clj.tlv :as tlv]
            [icn-clj.face.udp :as udp]
            [rice.client :as client])
  (:gen-class))

(defn print-line [s]
  (println s)
  (flush))

(defn -main [& args]
  (let [host (or (first args) "127.0.0.1")
        port (Long/parseLong (or (second args) "16367"))
        method (or (nth args 2 nil) "/rice/demo/compute")
        params (->> (drop 3 args)
                    (map (fn [arg]
                           (let [eq (.indexOf ^String arg "=")]
                             (if (pos? eq)
                               {:key (subs arg 0 eq)
                                :value (tlv/utf8 (subs arg (inc eq)))}
                               {:key arg :value (byte-array 0)}))))
                    vec)
        params (if (seq params) params [{:key "input" :value (tlv/utf8 "hello")}])
        sock (udp/open 0)]
    (try
      (let [{:keys [ok content error]}
            (client/invoke!
             {:socket sock :host host :port port}
             {:method-prefix (name/from-uri method)
              :params params
              :ecdh? true
              :max-retries 20
              :log print-line})]
        (if ok
          (do (print-line (str "RESULT: " (tlv/utf8-str content)))
              (System/exit 0))
          (do (print-line (str "INVOKE-FAILED: " error))
              (System/exit 1))))
      (catch clojure.lang.ExceptionInfo e
        (print-line (str "INVOKE-FAILED: " (.getMessage e)))
        (System/exit 1))
      (finally
        (udp/close! sock)))))

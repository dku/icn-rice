(ns rice.test-runner
  (:require [clojure.test :as t]
            [rice.profile-test]
            [rice.crypto-test]
            [rice.rice-test]))

(defn -main [& _]
  (let [{:keys [fail error]}
        (apply t/run-tests '[rice.profile-test
                             rice.crypto-test
                             rice.rice-test])]
    (shutdown-agents)
    (System/exit (if (and (zero? fail) (zero? error)) 0 1))))

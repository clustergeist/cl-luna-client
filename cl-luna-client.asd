(asdf:defsystem "cl-luna-client"
  :description "Luna 2 cluster client"
  :version "2.2.0"
  :license "GPL-3.0-or-later"
  :depends-on ("sb-posix" "sb-bsd-sockets")
  :components ((:static-file "data/grammar.json")
               (:module "src" :serial t
                :components ((:file "packages") (:file "core") (:file "json")
                             (:file "operations") (:file "redaction")
                             (:file "store") (:file "profiles")
                             (:file "diagnostics") (:file "http") (:file "documents")
                             (:file "mounts") (:file "records") (:file "crud") (:file "jobs")
                             (:file "identity") (:file "secrets") (:file "hardware")
                             (:file "nodes") (:file "images") (:file "network")
                             (:file "grammar") (:file "report"))))
  :in-order-to ((asdf:test-op (asdf:test-op "cl-luna-client/tests"))))

(asdf:defsystem "cl-luna-client/broker-adapter"
  :depends-on ("cl-luna-client" "clustergeist-broker/client")
  :components ((:file "src/broker-adapter"))
  :in-order-to ((asdf:test-op (asdf:test-op "cl-luna-client/broker-adapter-tests"))))

(asdf:defsystem "cl-luna-client/broker-adapter-tests"
  :depends-on ("cl-luna-client/broker-adapter" "clustergeist-broker")
  :serial t
  :components ((:file "tests/broker-definition") (:file "tests/broker-adapter"))
  :perform (asdf:test-op (op component)
             (uiop:symbol-call :luna :test-broker-definition)
             (uiop:symbol-call :luna :test-broker-adapter)))

(asdf:defsystem "cl-luna-client/cli"
  :depends-on ("cl-luna-client")
  :serial t
  :components ((:file "src/tables") (:file "src/completion") (:file "src/cli")))

(asdf:defsystem "cl-luna-client/tests"
  :depends-on ("cl-luna-client/cli")
  :serial t
  :pathname "tests/"
  :components ((:file "core") (:file "grammar") (:file "json") (:file "http")
               (:file "diagnostics") (:file "documents") (:file "mounts")
               (:file "records") (:file "tables") (:file "identity")
               (:file "jobs") (:file "images") (:file "hardware") (:file "nodes")
               (:file "network") (:file "secrets") (:file "completion")
               (:file "coverage") (:file "operations") (:file "policy") (:file "cli-policy")
               (:file "store") (:file "profiles")
               (:file "oracle") (:file "run"))
  :perform (asdf:test-op (op component) (uiop:symbol-call :luna :run-tests)))

;;;; Load in a fresh Autolith worker from the cl-luna-client project root.
(defpackage #:luna-broker-pipeline-tests (:use #:cl))
(in-package #:luna-broker-pipeline-tests)

(defvar *registry* (make-instance 'autolith::tool-registry))

(let* ((root (uiop:pathname-parent-directory-pathname
              (uiop:pathname-directory-pathname *load-truename*))))
  (let ((autolith::*user-init-loading-p* t))
    (autolith:declare-lode :system "luna" :source (list :file (namestring root))))
  (asdf:load-asd (merge-pathnames "cl-luna-client.asd" root))
  (asdf:load-asd (merge-pathnames "luna.asd" root))
  (asdf:load-system "luna"))

(defclass pipeline-provider (autolith::model-provider)
  ((configuration :initarg :configuration :reader pipeline-configuration)
   (results :initarg :results :accessor pipeline-results)
   (requests :initform nil :accessor pipeline-requests)))

(defmethod autolith::provider-configuration ((provider pipeline-provider))
  (pipeline-configuration provider))

(defmethod autolith::provider-request-object
    ((provider pipeline-provider) conversation namespaces &key goal-context compaction-p)
  (declare (ignore provider goal-context))
  (values (argo:json-object
           "messages" (coerce (autolith::conversation-input-items-for-request
                               conversation :include-ephemeral-p (not compaction-p)) 'vector)
           "tools" namespaces)
          nil))

(defmethod autolith::provider-stream-turn
    ((provider pipeline-provider) (conversation autolith::conversation)
     &key tool-namespaces event-callback goal-context compaction-p)
  (declare (ignore tool-namespaces event-callback goal-context compaction-p))
  (push (copy-list (autolith::conversation-input-items-for-request conversation))
        (pipeline-requests provider))
  (or (pop (pipeline-results provider)) (error "Pipeline provider exhausted.")))

(defun pipeline-result (id items)
  (make-instance 'autolith::provider-result
                 :response-id id :output-items items
                 :tool-calls (remove-if-not #'autolith::function-call-item-p items)
                 :usage (argo:json-object "input_tokens" 1 "output_tokens" 1)
                 :metadata (make-instance 'autolith::provider-response-metadata)
                 :turn-completion :unspecified))

(defun run-pipeline-test ()
  (let* ((dir (uiop:ensure-directory-pathname
               (uiop:run-program '("mktemp" "-d" "/tmp/luna-pipeline.XXXXXXXX") :output :line)))
         (settings (merge-pathnames "luna.sexp" dir))
         (calls nil)
         (luna-lode:*broker*
           (lambda (profile request)
             (push (list profile (luna:request-method request) (luna:request-path request)) calls)
             (values (luna:make-response :status 200
                      :body (luna:obj "config" (luna:obj "node" (luna:obj "n1" (luna:obj))))) nil)))
         (original (symbol-function 'luna-lode::settings-pathname))
         (run nil))
    (unwind-protect
         (progn
           (with-open-file (out settings :direction :output :if-exists :error)
             (write-string "(:auth (:mode :broker :default-profile :east) :profiles ((:east :policy :read)))" out))
           (sb-posix:chmod settings #o600)
           ;; Limit the settings override to activation in this isolated test worker.
           (unwind-protect
                (progn
                  (setf (symbol-function 'luna-lode::settings-pathname) (lambda () settings))
                  (setf run (autolith::lode-activate "luna" :registry *registry*)))
             (setf (symbol-function 'luna-lode::settings-pathname) original))
           (let* ((configuration (autolith::configuration-create :data-root dir :cache-root dir
                                                                 :durable-p nil :defer-provider-validation-p t))
                  (conversation (autolith::conversation-create configuration :identifier "lunapipeline"))
                  (generation (luna-lode::settings-generation (luna-lode::settings)))
                  (arguments (argo:json-object "profile" "east" "generation" generation "operation" "list"))
                  (call (argo:json-object "type" "function_call" "call_id" "fixture-call"
                                          "name" "use"
                                          "arguments" (argo:json-encode (argo:json-object "name" "luna.node" "arguments" arguments))))
                  (answer (argo:json-object "type" "message" "role" "assistant"
                                            "content" (vector (argo:json-object "type" "output_text" "text" "done"))))
                  (provider (make-instance 'pipeline-provider :configuration configuration
                                           :results (list (pipeline-result "one" (list call))
                                                          (pipeline-result "two" (list answer)))))
                  (agent (autolith::agent-create :configuration configuration :provider provider
                                                 :conversation conversation :tool-registry *registry* :worker :unused)))
             (autolith::agent-run-user-turn agent "List fixture nodes.")
             (let ((outputs (loop for item in (autolith::conversation-input-items conversation)
                                  when (equal "function_call_output" (gethash "type" item))
                                    collect (gethash "output" item))))
               (assert (= 2 (length (pipeline-requests provider))))
              (assert (equal '(("east" :get "/config/node")) calls) () "Calls: ~S; output: ~S" calls outputs)
               (assert (= 1 (length outputs)))
               (assert (search "\"status\":\"ok\"" (first outputs)))
               (format t "~&LUNA BROKER AGENT PIPELINE PASSED.~%"))))
      (when run (autolith::lode-deactivate run :registry *registry*))
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))

(run-pipeline-test)

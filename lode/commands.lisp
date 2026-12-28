(in-package #:luna-lode)

(defvar *overrides* (make-hash-table :test #'equal))
(defvar *overrides-lock* (sb-thread:make-mutex :name "Luna conversations"))

(defun conversation-key (id)
  (check-type id (and string (not (string 0))))
  ;; Accept displayed channel IDs as well as their stored forms.
  (if (and (= 8 (length id)) (char= #\- (char id 1)))
      (host :conversation-identifier-normalize id)
      id))

(defun effective-settings (entry config)
  (list :mode (or (getf entry :mode) (settings-mode config))
        :profile (copy-seq (or (getf entry :profile) (settings-profile config)))))

(defun forget-removed-children ()
  ;; Autolith 0.78 has no child removal callback. Check storage only when
  ;; admitting a new child, not on every request.
  (maphash (lambda (id entry)
             (let ((path (getf entry :path)))
               (when (and path (not (host :conversation-storage-occupied-p path)))
                 (remhash id *overrides*))))
           *overrides*))

(defun conversation-settings (conversation-id &key parent-id pathname (config (settings)))
  "Return a detached intent plist. Snapshot parent defaults once per child."
  (let ((id (conversation-key conversation-id)))
    (sb-thread:with-mutex (*overrides-lock*)
      (let ((entry (gethash id *overrides*)))
        (when (and parent-id (not (getf entry :inherited)))
          (forget-removed-children)
          (let* ((parent (gethash (conversation-key parent-id) *overrides*))
                 (base (effective-settings parent config)))
            (setf entry (list :mode (or (getf entry :mode) (getf base :mode))
                              :profile (or (getf entry :profile) (getf base :profile))
                              :inherited t :path pathname)
                  (gethash id *overrides*) entry)))
        (when (and pathname (getf entry :inherited)) (setf (getf entry :path) pathname))
        (effective-settings entry config)))))

(defun set-conversation-settings (conversation-id &key (mode nil mode-p) (profile nil profile-p))
  "Atomically set intent. Use :reset on either preference for configured defaults."
  (let* ((id (conversation-key conversation-id)) (config (settings))
         (name (when (and profile-p (not (eq profile :reset))) (public-name profile))))
    (when (and mode-p (not (member mode '(:read :write :admin :reset))))
      (settings-error "Expected :read, :write, :admin or :reset."))
    (when (and name (not (lookup-profile name config))) (settings-error "Unknown Luna profile."))
    (sb-thread:with-mutex (*overrides-lock*)
      (let ((entry (gethash id *overrides*)))
        (when mode-p (setf (getf entry :mode) (unless (eq mode :reset) mode)))
        (when profile-p (setf (getf entry :profile) (copy-seq name)))
        (setf (gethash id *overrides*) entry)
        (effective-settings entry config)))))

(defun current-intent (conversation config)
  (conversation-settings (host :conversation-identifier conversation) :config config
                         :parent-id (host :conversation-parent-identifier conversation)
                         :pathname (host :conversation-pathname conversation)))

(defun intent-line (intent config)
  (destructuring-bind (&key mode profile) intent
    (let ((target (lookup-profile profile config)))
      (format nil "Luna: auth=~(~A~) profile=~A generation=~D intent=~(~A~) ~A."
              (settings-auth-mode config) profile (settings-generation config) mode
              (if target
                  (format nil "policy=~(~A~)" (profile-policy target))
                  "profile unavailable, reselect before execution")))))

(defun luna-context (request)
  (let* ((config (settings))
         (intent (current-intent (host :request-context-conversation request) config)))
    (when (find "luna" (host :request-context-tool-namespaces request)
                :test #'equal :key (lambda (ns) (host :json-get ns "name")))
      (host :make-context-contribution :identifier "luna" :lifetime :next-request
            :instruction (format nil "~A Pass profile and generation together for execution."
                                 (intent-line intent config))))))

(defun command-handler (key application &optional (value nil supplied-p))
  (let* ((conversation (host :application-conversation application))
         (failure nil)
         (config (if (eq key :reload)
                     (handler-case (reload-settings)
                       (luna:usage-error (condition)
                         (setf failure condition)
                         (settings)))
                     (settings)))
         (intent (current-intent conversation config)))
    (when supplied-p
      (unless (member key '(:mode :profile)) (settings-error "Expected no arguments."))
      (set-conversation-settings (host :conversation-identifier conversation) key value)
      (setf config (settings) intent (current-intent conversation config)))
    (let ((line (intent-line intent config)))
      (when failure
        (setf line (format nil "Reload rejected: ~A Previous settings active. ~A"
                           (luna:error-message failure) line)))
      (when (member key '(:status :reload))
        (setf line (format nil "~A Defaults: profile=~A intent=~(~A~). Profiles: ~{~A~^, ~}."
                           line (settings-profile config) (settings-mode config)
                           (mapcar #'profile-name (settings-profiles config)))))
      (host :application-present-document application (host :document-line line)))
    (values :continue (if (member key '(:mode :profile)) (getf intent key) intent))))

(defparameter *commands*
  '((luna-mode :mode "Show or set Luna intent (:read, :write, :admin, :reset)" "[MODE]")
    (luna-profile :profile "Show or select a configured Luna profile, or :reset" "[PROFILE]")
    (luna-status :status "Show Luna authentication, generation, intent, policy and profiles")
    (luna-reload :reload "Reload luna.sexp and show Luna status")))

(defun install-commands ()
  (let ((source (host :lode-registration-source "luna")))
    (loop for (symbol key description hint) in *commands* do
      (let ((action key))
        (host :register-application-command
              (host :application-command-create
                    :definition-name symbol :name (string-downcase symbol)
                    :argument hint :description description :tip description
                    :busy-behavior :execute :terminal-behavior :shared
                    :lambda-list (when hint '(&optional value))
                    :handler (lambda (app &rest args) (apply #'command-handler action app args)))
              :source source)))
    (host :register-context-contributor "luna" 'luna-context :source source)))

(defun deactivate ()
  (unwind-protect
       (let ((source (host :lode-registration-source "luna")))
         (unwind-protect (host :context--remove-registration-source source)
           (host :application-command--remove-registration-source source)))
    (sb-thread:with-mutex (*settings-lock*) (setf *settings* nil *settings-file* nil))
    (sb-thread:with-mutex (*overrides-lock*) (clrhash *overrides*))))

(defun activate (context)
  "Return cleanup without touching host state in the verification worker."
  (when (getf (autolith-manager:context-data context) :lode-verification)
    (return-from activate (constantly nil)))
  (let ((ready nil))
    (unwind-protect
         (progn
           (setf *settings-file* (settings-pathname))
           (reload-settings)
           (install-commands)
           (setf ready t)
           #'deactivate)
      (unless ready (deactivate)))))

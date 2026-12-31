(in-package #:luna)

(defun cli-progress (line)
  (write-line line)
  (finish-output))

(defun cli-action-order (family children)
  ;; The reference warning follows handler order, not argparse declaration order.
  (let ((order '("list" "show" "add" "change" "rename" "clone" "remove" "member"
                 "pack" "cancel" "kernel" "tag" "updatecerts"
                 "osgrab" "ospush" "biosgrab" "biospush" "firmwarepush"
                 "listinterface" "showinterface" "changeinterface" "removeinterface" "renameinterface"
                 "listinventory" "showinventory" "refreshinventory" "setupredfish"
                 "addmember" "removemember" "map" "addmap" "removemap")))
    (when (equal family "cloud") (push "rename" children)) ; displayed, not accepted
    (when (equal family "biosconfig")
      (setf order '("list" "show" "change" "clone" "rename" "remove" "status")))
    (stable-sort children #'< :key (lambda (name) (or (position name order :test #'equal)
                                                     (length order))))))

(defun cli-prefix-children (path)
  "Return children for incomplete prefixes with no implicit operation."
  (unless (member path '(("cluster") ("osimage" "tag") ("network" "route")
                         ("network" "dns") ("secrets" "list")) :test #'equal)
    (let ((node (reduce (lambda (node word) (getv node "children" word)) path :initial-value *grammar*)))
      (keys (getv node "children")))))

(defun cli-prefix (inv &optional (children (cli-prefix-children (invocation-path inv))))
  (when children
    (destructuring-bind (family &rest rest) (invocation-path inv)
      (cond ((equal family "service")
             (job-warning (if rest
                              "Kindly choose action from ['start', 'stop', 'restart', 'reload', 'status']."
                              "Kindly choose service ['dhcp', 'dns'].")))
            ((equal family "monitor")
             (job-warning "Use status or queue to see the status of monitor service."))
            ((equal family "control")
             (job-warning (if rest
                              (format nil "Kindly choose from [~{'~A'~^, ~}]" children)
                              "Kindly choose from ['power', 'sel', 'chassis', 'redfish', 'nextboot'].")))
            ((and (equal family "secrets") rest)
             (warn-user "Either select node or group")
             (make-result :view :silent))
            (t (message-result (format nil "Kindly choose from [~{'~A'~^, ~}]."
                                       (cli-action-order family children))))))))

(defvar *cli-settings-file* nil
  "Override the implicit settings pathname for isolated CLI tests.")

(defun cli-profile-options (argv client)
  (multiple-value-bind (words file name) (split-cli-profile-options argv)
    (when (and client (or file name))
      (usage-error "Cannot combine a supplied client and profile selectors"))
    (let ((config (unless client
                    (load-settings (or file *cli-settings-file*
                                       (merge-pathnames ".config/luna/luna.sexp"
                                                        (uiop:ensure-directory-pathname
                                                         (or (uiop:getenvp "HOME") (user-homedir-pathname)))))
                                   :optional (not (or file name))))))
      (values words (when config
                      (or (lookup-profile (or name (settings-profile config)) config)
                          (usage-error "Unknown Luna profile")))
              (when config (settings-auth-mode config))))))

(defun cli-profile-help (profile client policy auth-mode)
  (format t "~&~%Profile selectors (place first, before --policy):
  --profile-file FILE   Use FILE instead of ~~/.config/luna/luna.sexp.
  --profile NAME        Override the file's default profile.
Without selectors, use the default profile if the file exists, otherwise
use native Luna discovery. Native configured profiles require verified HTTPS.
Use --policy to lower a configured ceiling. Native login and logout require admin.
Run with --help after selectors to check the selection without connecting.~%")
  (cond (profile (format t "~&Authentication: ~(~A~), profile: ~A" auth-mode (profile-name profile)))
        (client (format t "~&Supplied client"))
        (t (format t "~&Native Luna discovery")))
  (format t ", effective policy: ~(~A~)~%" policy))

(defun run-cli-command (argv profile client validate auth-mode &optional store-open)
  (let ((*diagnostic-level* nil) (connection client) effective descriptor
        (*read-display-preferences* (and (not client) *read-display-preferences*)))
    (labels ((policy (requested)
               (if profile (narrow-policy (profile-policy profile) requested)
                   (cli-effective-policy client requested)))
             (check-operation (path requested)
               (when (and (eq auth-mode :broker)
                          (member path '(("access" "login") ("access" "logout")) :test #'equal))
                 (usage-error "Login and logout are controlled by the broker"))
               (setf effective (policy requested)
                     descriptor (unless (cli-prefix-children path)
                                  (authorize-operation path effective))))
             (connect ()
               (or connection
                   (setf connection (if (eq auth-mode :broker)
                                        (make-broker-client :profile (profile-name profile)
                                                            :broker *broker* :policy effective
                                                            :progress #'cli-progress)
                                        (http-client :policy effective :progress #'cli-progress)))))
             (controllers ()
               ;; These two commands need authorized discovery during parsing.
               ;; Finish parsing and dispatch under the same store lock.
               (when (and profile (not store-open) (not (eq auth-mode :broker)))
                 (return-from run-cli-command
                   (call-with-configured-profile
                    profile (lambda () (run-cli-command argv profile client validate auth-mode t)))))
               (handler-case (controller-names (connect))
                 (luna-error (e) (when (or profile (eql 500 (error-status e))) (error e)) nil)))
             (dispatch (inv local)
               (unless (or client profile) (log-invocation inv))
               (if local
                   (setf connection (make-client :policy effective))
                   (progn (connect) (when (and validate (not (eq auth-mode :broker)))
                                      (validate-daemon connection))))
               (render-result (execute connection inv :policy effective))))
      (multiple-value-bind (inv requested)
          (parse-cli argv :controllers #'controllers :check-operation #'check-operation)
        (cond
          ((result-p inv)
           (render-result inv)
           (when (equal (result-message inv) (getv *grammar* "help"))
            (cli-profile-help profile client (policy requested) auth-mode)))
          ((null descriptor) (render-result (cli-prefix inv)))
          (t
           (let* ((path (operation-path descriptor))
                  (login (equal path '("access" "login")))
                  (local (or login (equal path '("access" "logout")))))
             (when (and local client)
               (usage-error "Login and logout require a credential store, not a supplied client"))
            (if (and profile (not store-open) (not (eq auth-mode :broker)))
                 (call-with-configured-profile profile (lambda () (dispatch inv local)) :create login)
                 (dispatch inv local)))))
        0))))

(defun run-cli (argv &key client (validate t))
  "Run an argv list (excluding program name). Return exit status, never terminate the caller."
  (let ((filtered nil) (observer *filtered-observer*))
    (let ((*filtered-observer* (lambda (flag)
                                 (when flag (setf filtered t))
                                 (when observer (funcall observer flag)))))
      (unwind-protect
           (handler-case
               (multiple-value-bind (words profile auth-mode) (cli-profile-options argv client)
                 (run-cli-command words profile client validate auth-mode))
             (usage-error (e) (format *error-output* "~A~&" e) 2)
             (luna-error (e)
               (let ((message (error-message e)))
                 (format *error-output* "~A~:[.~;~]~&" message (or (find #\Newline message)
                                                                    (uiop:string-suffix-p message "."))))
               1)
             (file-error () (format *error-output* "File error.~%") 1)
             (sb-sys:interactive-interrupt () (format *error-output* "~%Keyboard Interrupted~%") 1))
        (when filtered (format *error-output* "Broker returned filtered data; results may be partial.~%"))))))

(defun main ()
  (restart-case
      (sb-ext:exit :code
        (handler-case
            (if (uiop:getenv "_ARGCOMPLETE") (complete-cli) (run-cli (cdr sb-ext:*posix-argv*)))
          (error (condition)
            ;; Keep low-level conditions inspectable in the REPL but never dump
            ;; request objects, credentials, or raw response data on the terminal.
            (format *error-output* "Luna client error (~A).~%" (type-of condition)) 1)))
    (abort () (sb-ext:exit :code 1))))

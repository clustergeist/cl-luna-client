(in-package #:luna-lode)

(defvar *broker* nil "Trusted broker callback, configured by the operator.")

(defun target-login (profile invocation)
  ;; Model arguments can constrain the approved identity but never supply it.
  (let* ((source (approved-input profile "login" t))
         (api (or (luna:getv (luna::read-approved-ini source) "API")
                  (require-input "login"))))
    (luna::login-approved invocation api)))

(defun target-client (profile)
  ;; Only configuration is read here. Handle transport errors separately once
  ;; a request may have reached the daemon.
  (handler-case (luna:http-client :policy (profile-policy profile))
    (luna::invalid-luna-password (e) (error e))
    (luna:luna-error ()
      (error 'input-required :message "Configure verified HTTPS and local Luna credentials for this profile."))))

(defun call-with-target (profile invocation function &optional (mode :native))
  "Run one authorized operation with a profile-local client."
  (let* ((path (luna:invocation-path invocation))
         (login-p (equal path '("access" "login")))
         (logout-p (equal path '("access" "logout"))))
    (if (eq mode :broker)
        (progn
          (when (or login-p logout-p)
            (luna::usage-error "Broker sessions are managed by the broker, not Luna login or logout."))
          (luna::check-operation-deadline)
          (funcall function (luna:make-broker-client :profile (profile-name profile)
                                                     :policy (profile-policy profile)
                                                     :broker *broker*)))
        (luna::call-with-configured-profile
         profile
         (lambda ()
           (luna::check-operation-deadline)
           (cond (login-p (target-login profile invocation))
                 (logout-p (luna::logout invocation))
                 (t (funcall function (target-client profile)))))
         :create login-p))))

(in-package #:luna-lode)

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

(defun call-with-target (profile invocation function)
  "Run one authorized operation with a strictly verified, profile-local client."
  (let* ((path (luna:invocation-path invocation))
         (login-p (equal path '("access" "login"))))
    (luna::call-with-configured-profile
     profile
     (lambda ()
       (luna::check-operation-deadline)
       (cond (login-p (target-login profile invocation))
             ((equal path '("access" "logout")) (luna::logout invocation))
             (t (funcall function (target-client profile)))))
     :create login-p)))

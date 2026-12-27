(in-package #:luna)

;;; Linux only. Walk from / using pinned directory descriptors and one literal
;;; component per syscall. Neither CL pathname expansion nor a second lookup of
;;; an untrusted filename should intervene between validation and reading.
#-linux (error "Luna credential stores require Linux")

(sb-alien:define-alien-routine ("openat" %openat) sb-alien:int
  (directory sb-alien:int) (name sb-alien:c-string) (flags sb-alien:int) (mode sb-alien:unsigned-int))
(sb-alien:define-alien-routine ("mkdirat" %mkdirat) sb-alien:int
  (directory sb-alien:int) (name sb-alien:c-string) (mode sb-alien:unsigned-int))
(sb-alien:define-alien-routine ("flock" %flock) sb-alien:int
  (fd sb-alien:int) (operation sb-alien:int))

(defconstant +o-cloexec+ #o2000000)
(defconstant +o-path+ #o10000000)
(defvar *configured-stores* nil "Profile directories in the active request's settings snapshot.")
(defvar *store-fd* nil "Descriptor holding the current operation's exclusive directory lock.")

(defun check-component (name)
  (when (or (member name '("" "." "..") :test #'equal) (find #\/ name) (find #\Null name))
    (usage-error "Invalid component in Luna file path"))
  name)

(defun file-components (path &key file)
  (let ((name (etypecase path (pathname (sb-ext:native-namestring path)) (string path))))
    (when (or (zerop (length name)) (and file (char= #\/ (char name (1- (length name))))))
      (usage-error "Expected a Luna file path"))
    (unless (char= #\/ (char name 0))
      (unless file (usage-error "Credential directory must be absolute"))
      (setf name (concatenate 'string (sb-posix:getcwd) "/" name)))
    (let ((parts (uiop:split-string name :separator '(#\/))))
      (when file (check-component (car (last parts))))
      (mapcar #'check-component
              (remove-if (lambda (part) (or (equal part "") (equal part "."))) parts)))))

(defun open-component (parent name flags &key optional)
  (let ((fd (%openat parent (check-component name)
                     (logior flags +o-cloexec+ sb-posix:o-nofollow) #o600)))
    (cond ((not (minusp fd)) fd)
          ((and optional (= sb-posix:enoent (sb-alien:get-errno))) nil)
          (t (usage-error "Cannot securely open Luna path component ~A" name)))))

(defun trusted-owner-p (stat)
  (let ((uid (sb-posix:stat-uid stat)))
    (or (zerop uid) (= uid (sb-posix:geteuid)))))

(sb-alien:define-alien-routine ("fgetxattr" %fgetxattr) sb-alien:long
  (fd sb-alien:int) (name sb-alien:c-string) (value sb-alien:system-area-pointer)
  (size sb-alien:unsigned-long))

(defun sole-primary-user-p (uid gid)
  ;; Group member lists omit primary memberships. Use getent for an isolated
  ;; NSS cursor: getpwent shares process state and can leave errno set at EOF.
  (let ((found nil) (shared nil))
    (flet ((scan (stream)
             (loop for line = (read-line stream nil) while line do
               (let ((fields (uiop:split-string line :separator '(#\:))))
                 (when (= gid (parse-integer (fourth fields)))
                   (if (= uid (parse-integer (third fields)))
                       (setf found t)
                       (setf shared t)))))))
      (handler-case
          (progn
            (uiop:run-program '("/usr/bin/getent" "passwd") :output #'scan :error-output nil)
            (and found (not shared)))
        (error () nil)))))

(defun private-home-group-p (fd stat)
  (let* ((uid (sb-posix:geteuid))
         (gid (sb-posix:stat-gid stat))
         (user (sb-posix:getpwuid uid))
         (group (sb-posix:getgrgid gid)))
    (and user group (= uid (sb-posix:stat-uid stat))
         (= gid (sb-posix:passwd-gid user))
         (equal (sb-posix:passwd-name user) (sb-posix:group-name group))
         (every (lambda (name) (equal name (sb-posix:passwd-name user)))
                (sb-posix:group-mem group))
         ;; With an extended ACL the group bits describe the ACL mask.
         (minusp (%fgetxattr fd "system.posix_acl_access" (sb-sys:int-sap 0) 0))
         (= (sb-alien:get-errno) sb-posix:enodata)
         (sole-primary-user-p uid gid))))

(defun check-directory (stat private tmp home-fd)
  (let ((mode (sb-posix:stat-mode stat)))
    (unless (and (sb-posix:s-isdir mode)
                 (cond (private
                        (and (= (sb-posix:geteuid) (sb-posix:stat-uid stat))
                             (= #o700 (logand mode #o7777))))
                       ;; Only /tmp, sticky and owned by the system root. The
                       ;; latter may have an unmapped uid in a user namespace.
                       ((and tmp (logtest mode #o1000)))
                       (t (and (trusted-owner-p stat) (not (logtest mode #o002))
                               (or (not (logtest mode #o020))
                                   (and home-fd (private-home-group-p home-fd stat)))))))
      (usage-error (if private "Credential directory must be user-owned and mode 0700"
                       "Unsafe Luna directory ancestor (ownership or permissions)")))))

(defun walk-directory (components function &key private create
                                            (home (or (uiop:getenvp "HOME") (user-homedir-pathname))))
  "Call FUNCTION on the last existing directory FD and any missing suffix."
  (handler-case
      (let* ((flags (logior sb-posix:o-rdonly sb-posix:o-directory))
             (home-parts (and (uiop:absolute-pathname-p home) (file-components home)))
             (home-tail (when (and home-parts
                                   (<= (length home-parts) (length components))
                                   (every #'equal home-parts components))
                          (nthcdr (1- (length home-parts)) components)))
             (fd (sb-posix:open "/" (logior flags +o-cloexec+))))
        (unwind-protect
             (progn
               (let ((root (sb-posix:fstat fd)))
                 (when (logtest #o022 (sb-posix:stat-mode root))
                   (usage-error "Unsafe root directory permissions"))
                 (loop for tail on components for part = (first tail)
                       for next = (open-component fd part flags :optional t) do
                       (unless next
                         (unless create (return-from walk-directory (funcall function fd tail)))
                         (when (and (minusp (%mkdirat fd part #o700))
                                    (/= sb-posix:eexist (sb-alien:get-errno)))
                           (usage-error "Cannot create private Luna directory"))
                         (setf next (open-component fd part flags)))
                       (sb-posix:close fd)
                       (setf fd next)
                       (let ((stat (sb-posix:fstat fd)))
                         (check-directory stat
                                          (or (and private (null (rest tail)))
                                              (and (eq tail (rest home-tail)) (equal part ".luna")))
                                          (and (eq components tail) (equal part "tmp")
                                               (= (sb-posix:stat-uid root) (sb-posix:stat-uid stat)))
                                          (and (eq tail home-tail) fd)))))
               (funcall function fd nil))
          (sb-posix:close fd)))
    (sb-posix:syscall-error () (usage-error "Cannot access Luna files securely"))))

(defun fd-path (fd &optional name)
  (format nil "/proc/self/fd/~D~@[/~A~]" fd name))

(defun read-component (directory name private optional function)
  ;; O_PATH pins even nonregular objects without opening devices or FIFOs.
  (let ((fd (open-component directory name +o-path+ :optional optional)))
    (when fd
      (unwind-protect
           (let* ((stat (sb-posix:fstat fd)) (mode (sb-posix:stat-mode stat)))
             (unless (and (sb-posix:s-isreg mode) (= 1 (sb-posix:stat-nlink stat))
                          (if private
                              (and (= (sb-posix:geteuid) (sb-posix:stat-uid stat))
                                   (member (logand mode #o7777) '(#o400 #o600)))
                              (and (trusted-owner-p stat) (not (logtest mode #o022)))))
               (usage-error "Unsafe Luna file ~A (type, ownership, links or permissions)" name))
             (with-open-stream (stream (sb-sys:make-fd-stream
                                        (sb-posix:open (fd-path fd) (logior sb-posix:o-rdonly +o-cloexec+))
                                        :input t :element-type 'character :external-format :utf-8))
               (funcall function stream)))
        (sb-posix:close fd)))))

(defun call-with-trusted-file (file private optional function)
  (let ((parts (file-components file :file t)))
    (walk-directory (butlast parts)
                    (lambda (fd missing)
                      (cond ((null missing) (read-component fd (car (last parts)) private optional function))
                            ((not optional) (usage-error "Missing Luna file directory")))))))

(defun call-with-settings-stream (file optional function)
  (call-with-trusted-file file nil optional function))

(defun call-with-credential-stream (file function)
  (call-with-trusted-file file t nil function))

(defun directory-key (fd missing)
  (let ((stat (sb-posix:fstat fd)))
    (list (sb-posix:stat-dev stat) (sb-posix:stat-ino stat) missing)))

(defun store-identity (directory)
  (let ((parts (file-components directory)))
    (unless parts (usage-error "Invalid credential directory"))
    (walk-directory parts #'directory-key :private t)))

(defun call-with-locked-store (directory thunk &key create)
  (let ((parts (file-components directory)))
    (unless parts (usage-error "Invalid credential directory"))
    (walk-directory
     parts
     (lambda (fd missing)
       (when missing (usage-error "Missing credential directory. Log in first."))
       ;; flock is per open file description, so this serializes threads as
       ;; well as processes. Closing the directory releases the lock on unwind.
       (loop while (minusp (%flock fd 2)) ; LOCK_EX
             unless (= sb-posix:eintr (sb-alien:get-errno))
               do (usage-error "Cannot lock Luna credential directory"))
       (unless (equal (directory-key fd nil) (store-identity directory))
         (usage-error "Credential directory changed while waiting for lock"))
       (let ((identities (mapcar #'store-identity *configured-stores*)))
         (unless (= (length identities) (length (remove-duplicates identities :test #'equal)))
           (usage-error "Profiles cannot share a credential directory")))
       (let ((*store-fd* fd)) (funcall thunk)))
     :private t :create create)))

(defun store-read (name)
  (read-component *store-fd* name t t #'uiop:slurp-stream-string))

(defun store-validate (name)
  (read-component *store-fd* name t t (constantly t)))

(defun store-delete (name)
  (when (store-validate name)
    (sb-posix:unlink (fd-path *store-fd* name))
    (sb-posix:fsync *store-fd*)))

(defun store-write (name string)
  (store-validate name)
  (let* ((temp (format nil ".luna-~D-~X" (sb-posix:getpid) (random (ash 1 64))))
         (path (fd-path *store-fd* temp))
         (fd (open-component *store-fd* temp (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-excl))))
    (unwind-protect
         (progn
           (with-open-stream (stream (sb-sys:make-fd-stream fd :output t :element-type 'character
                                                               :external-format :utf-8))
             (write-string string stream)
             (finish-output stream)
             (sb-posix:fsync fd))
           (sb-posix:rename path (fd-path *store-fd* name))
           (setf path nil)
           (sb-posix:fsync *store-fd*))
      (when path (sb-posix:unlink path)))))

(defun sha256-hex (data)
  "Pass the bytes only over a pipe, never as process arguments or a temporary file."
  (let ((process (sb-ext:run-program "/usr/bin/sha256sum" nil :environment nil :wait nil
                                     :input :stream :output :stream :error nil)))
    (unwind-protect
         (progn
           (with-open-stream (input (sb-ext:process-input process))
             (write-sequence (if (stringp data) (sb-ext:string-to-octets data :external-format :utf-8) data)
                             input))
           (sb-ext:process-wait process)
           (unless (eql 0 (sb-ext:process-exit-code process)) (fail "Cannot hash Luna data"))
           (subseq (read-line (sb-ext:process-output process)) 0 64))
      (sb-ext:process-close process))))

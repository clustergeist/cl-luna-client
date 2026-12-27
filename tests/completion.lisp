(in-package #:luna)

(defun test-completion-bash ()
  ;; Exercise every static case in one real shell. An accidental fallback to
  ;; dynamic completion has no executable to supply the missing words.
  (let ((checks (make-string-output-stream)))
    (write-line "source completions/luna || exit 1" checks)
    (labels ((walk (node words)
               (let ((names (keys (getv node "children"))))
                 (when names
                   (when (equal words '("luna" "network" "dns"))
                     (setf words (append words '("lan"))))
                   (format checks "COMP_WORDS=(~{~a ~}'') COMP_CWORD=~d; _luna false~%"
                           words (length words))
                   (format checks "[[ ${COMPREPLY[*]} == '~a' ]] || exit 1~%" (join " " names))
                   (dolist (name names)
                     (walk (getv node "children" name) (append words (list name))))))))
      (walk *grammar* '("luna")))
    (write-line "COMP_WORDS=(luna --policy '') COMP_CWORD=2; _luna false
 [[ ${COMPREPLY[*]} == 'read write admin' ]] || exit 1" checks)
    (write-line "fixture() { [[ $_ARGCOMPLETE == 1 && $COMP_LINE == 'luna node show a' ]] && printf 'a b\\vac' >&8; }
COMP_LINE='luna node show a' COMP_POINT=16 COMP_WORDS=(luna node show a) COMP_CWORD=3
_luna fixture
[[ ${#COMPREPLY[@]} == 2 && ${COMPREPLY[0]} == 'a b' && ${COMPREPLY[1]} == ac ]]" checks)
    (uiop:run-program '("bash") :input (make-string-input-stream (get-output-stream-string checks))
                                 :directory (truename (asdf:system-relative-pathname :cl-luna-client "")))))

(defun test-completion ()
  (let ((*http-runner* (lambda (config) (declare (ignore config)) (error "Unexpected HTTP call"))))
    (let ((client (make-client :policy :admin :transport
                               (lambda (request) (declare (ignore request))
                                 (error "Unexpected completion lookup")))))
      (flet ((check (line answers)
               (assert (equal answers (completion-line line :client client :breaks "=")))))
        (check "luna --prof" '("--profile-file" "--profile"))
        (check "luna --profile production --prof" '("--profile-file"))
        (check "luna --profile-file missing --profile lab --policy read no" '("node"))
        (check "luna --po" '("--policy"))
        (check "luna --policy " '("read" "write" "admin"))
        (check "luna --policy=ad" '("admin"))
        (check "luna --policy write no" '("node"))
        (check "luna --policy=read no" '("node"))
        (check "luna control power sta" '("status"))
        (check "luna network dns lan l" '("list"))
        (check "luna node list --ra" '("--raw"))
        (check "luna node change n --install-mode=fu" '("full"))
        (check "luna redfishsetup addaccount --role O" '("Operator"))
        (assert (equal '("node ") (completion-line "luna no ignored" :point 7 :add-space t)))
        (let ((file (namestring (asdf:system-relative-pathname :cl-luna-client "completions/luna"))))
          (check (format nil "luna control redfish upload --file '~a" file) (list file)))
        (dolist (line '("luna node show a" "luna node show 'a" "luna node showinterface 'a b' et"
                        "luna secrets show group g --secret f" "luna secrets show cluster b"
                        "luna secrets list node -s " "luna cluster change --ctrl"
                        "luna --profile lab node show a" "luna --profile ../bad node show a"
                        "luna --profile " "luna --profile-file --profile lab node show a"
                        "luna --profile-file missing cluster change --ctrl"))
          (check line nil)
          (assert (null (completion-line line))))
        (check "luna --policy=read cluster change --ctrl" nil)
        (check "luna --policy read cluster change --ctrl" nil)
        (check "luna --pol=read cluster change --ctrl" nil)
        (check "luna --policy bogus cluster change --ctrl" nil))))
  (test-completion-bash)
  t)

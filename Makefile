SBCL ?= sbcl
PREFIX ?= /usr/local
LOAD = $(SBCL) --no-sysinit --no-userinit --non-interactive --eval '(require :asdf)' --eval '(asdf:load-asd (truename "cl-luna-client.asd"))'

.PHONY: all test test-broker integration check check-daemon check-inventory install install-broker clean
all: build/luna

build/luna: cl-luna-client.asd $(wildcard src/*.lisp) data/grammar.json
	mkdir -p build
	$(LOAD) --eval '(asdf:load-system :cl-luna-client/cli)' \
	  --eval '(sb-ext:save-lisp-and-die "$@" :executable t :save-runtime-options t :toplevel (function luna:main))'

# ASDF must be able to find clustergeist-broker/client for this variant.
build/luna-broker: cl-luna-client.asd $(wildcard src/*.lisp) data/grammar.json
	mkdir -p build
	$(LOAD) --eval '(asdf:load-system :cl-luna-client/cli)' \
	  --eval '(asdf:load-system :cl-luna-client/broker-adapter)' \
	  --eval '(setf luna:*broker* (luna:make-broker-adapter))' \
	  --eval '(sb-ext:save-lisp-and-die "$@" :executable t :save-runtime-options t :toplevel (function luna:main))'

test:
	$(LOAD) --eval '(asdf:test-system :cl-luna-client)'

# ASDF must also be able to find clustergeist-broker and its client.
test-broker:
	$(LOAD) --eval '(asdf:test-system :cl-luna-client/broker-adapter)'

integration: build/luna
	$(SBCL) --script tests/integration.lisp

check: test integration

# Directory containing the asdf/ and manager/ systems in a release.
AUTOLITH_ROOT ?= $(or $(XDG_DATA_HOME),$(HOME)/.local/share)/autolith/installation/current/libexec/autolith
LODE_SYSTEMS ?= $(firstword $(wildcard $(AUTOLITH_ROOT)/.qlot/dists/autolith-asdf/software/*/systems))
LODE_LOAD = $(LOAD) --eval '(asdf:initialize-source-registry `(:source-registry (:directory ,(truename "./")) $(if $(LODE_SYSTEMS),(:tree ,(truename "$(LODE_SYSTEMS)/"))) :inherit-configuration))' \
  --eval '(asdf:load-system "autolith-asdf")'
.PHONY: check-lode check-host standalone
check-lode:
	$(LODE_LOAD) --eval '(asdf:test-system "luna-lode-tests")'

check-host:
	bash tests/check-host.sh

# Keep legacy ASDF aliases outside the plugin source registry.
standalone:
	mkdir -p build
	tar -cf build/cl-luna-client.tar cl-luna-client.asd Makefile README.org LICENSE.txt src/*.lisp data/*.json broker/*.json completions/luna \
	  $(filter-out tests/lode-host.lisp,$(wildcard tests/*.lisp)) tools/export_grammar.py tools/local_daemon.py tools/oracle.py \
	  --transform='s,^tools/standalone.asd.in$$,luna.asd,' tools/standalone.asd.in

check-daemon: build/luna
	build/daemon-venv/bin/python -B tools/local_daemon.py

check-inventory: build/luna
	build/daemon-venv/bin/python -B tools/local_daemon.py --inventory

.PHONY: check-clustergeist
check-clustergeist: build/luna
	build/daemon-venv/bin/python -B tools/local_daemon.py --inventory --clustergeist

install: build/luna
	install -Dm755 $< $(DESTDIR)$(PREFIX)/bin/luna
	install -Dm644 completions/luna $(DESTDIR)$(PREFIX)/share/bash-completion/completions/luna

install-broker: build/luna-broker
	install -Dm755 $< $(DESTDIR)$(PREFIX)/bin/luna
	install -Dm644 completions/luna $(DESTDIR)$(PREFIX)/share/bash-completion/completions/luna

clean:
	rm -f build/luna build/luna-broker

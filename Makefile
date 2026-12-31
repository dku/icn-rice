SHELL := /bin/bash

# The C++ build tree of this repository's ndn-cxx library
NDN_CXX_BUILD ?= $(CURDIR)/ndn-cxx/build
# WORKSPACE: the build tree with the patched NFD/ndnd forwarders
# (Reflexive Forwarding support) and the patched ndn-cxx install.
WORKSPACE ?= /Users/dku/Documents/ndn-reflexive

.PHONY: help build-cxx test-cxx test-go test-clj e2e-nfd e2e-ndnd interop interop-clj test clean

help:
	@echo "Targets:"
	@echo "  build-cxx   build the ndn-cxx RICE library and tools (CMake)"
	@echo "  test-cxx    run the C++ unit tests"
	@echo "  test-go     run the Go unit tests"
	@echo "  test-clj    run the Clojure unit tests"
	@echo "  e2e-nfd     C++ apps over NFD"
	@echo "  e2e-ndnd    Go apps over ndnd"
	@echo "  interop     both directions across NFD <-> ndnd (C++ <-> Go)"
	@echo "  interop-clj both directions across ndnd (icn-clj <-> Go)"
	@echo "  test        everything"

build-cxx:
	export PKG_CONFIG_PATH=$(WORKSPACE)/install/lib/pkgconfig:/opt/homebrew/lib/pkgconfig:/opt/homebrew/opt/openssl@3/lib/pkgconfig && \
	cmake -S ndn-cxx -B $(NDN_CXX_BUILD) -DCMAKE_BUILD_TYPE=Release && \
	cmake --build $(NDN_CXX_BUILD) -j6

test-cxx: build-cxx
	$(NDN_CXX_BUILD)/bin/rice-test

test-go:
	cd ndn-go && go build ./... && go test ./...

test-clj:
	cd ndn-clj && clojure -J-Djava.net.preferIPv4Stack=true -M:test

e2e-nfd: build-cxx
	WORKSPACE=$(WORKSPACE) $(CURDIR)/tests/run-e2e-rice-nfd.sh

e2e-ndnd: test-go
	WORKSPACE=$(WORKSPACE) $(CURDIR)/tests/run-e2e-rice-ndnd.sh

interop: build-cxx test-go
	WORKSPACE=$(WORKSPACE) $(CURDIR)/tests/run-rice-interop.sh

interop-clj: test-clj
	$(CURDIR)/tests/run-rice-clj-interop.sh $(WORKSPACE)/ndnd

test: test-cxx test-go e2e-nfd e2e-ndnd interop

clean:
	rm -rf ndn-cxx/build /tmp/ndn-rice

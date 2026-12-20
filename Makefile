BINDIR      := $(CURDIR)/bin
INSTALL_PATH ?= /usr/local/bin
BINNAME     ?= rdpgw
BINNAME2    ?= rdpgw-auth

# Rebuild the binary if any of these files change
SRC := $(shell find . -type f -name '*.go' -print) go.mod go.sum

# Required for globs to work correctly
SHELL      = /usr/bin/env bash

GIT_COMMIT = $(shell git rev-parse HEAD)
GIT_SHA    = $(shell git rev-parse --short HEAD)
GIT_TAG    = $(shell git describe --tags --abbrev=0 --exact-match 2>/dev/null)
GIT_DIRTY  = $(shell test -n "`git status --porcelain`" && echo "dirty" || echo "clean")

ifdef VERSION
	BINARY_VERSION = $(VERSION)
endif
BINARY_VERSION ?= ${GIT_TAG}

VERSION_METADATA = unreleased
# Clear the "unreleased" string in BuildMetadata
ifneq ($(GIT_TAG),)
	VERSION_METADATA =
endif

.PHONY: all
all: mod build

# ------------------------------------------------------------------------------
#  build

.PHONY: build
build: $(BINDIR)/$(BINNAME)

$(BINDIR)/$(BINNAME): $(SRC)
	go build $(GOFLAGS) -trimpath -tags '$(TAGS)' -ldflags '$(LDFLAGS)' -o '$(BINDIR)'/$(BINNAME) ./cmd/rdpgw
	go build $(GOFLAGS) -trimpath -tags '$(TAGS)' -ldflags '$(LDFLAGS)' -o '$(BINDIR)'/$(BINNAME2) ./cmd/auth

# ------------------------------------------------------------------------------
#  install

.PHONY: install
install: build
	@install "$(BINDIR)/$(BINNAME)" "$(INSTALL_PATH)/$(BINNAME)"

# ------------------------------------------------------------------------------
#  mod

.PHONY: mod
mod:
	go mod tidy

# ------------------------------------------------------------------------------
#  test

.PHONY: test
test:
	go test -cover -v ./...

# Runs the winbind backend against Samba's real ntlm_auth in a container
# (no domain controller needed), once with a fully qualified and once with
# a short host name. Uses docker; set DOCKER to use another container tool
# with the same command line, for example: make test-integration DOCKER=podman
NTLM_INTEGRATION_IMAGE ?= rdpgw-ntlm-integration
DOCKER ?= docker

.PHONY: test-integration
test-integration:
	$(DOCKER) build -t $(NTLM_INTEGRATION_IMAGE) cmd/auth/ntlm/testdata/integration
	@set -e; for host in gw.example.test gw; do \
		case $$host in *.*) domain=$${host#*.} ;; *) domain= ;; esac; \
		echo "== host name $$host"; \
		$(DOCKER) run --rm --hostname $$host -e RDPGW_TEST_DNS_DOMAIN=$$domain \
			-v '$(CURDIR)':/src:ro -w /src $(NTLM_INTEGRATION_IMAGE) \
			go test -tags integration -run Integration -count=1 -v ./cmd/auth/ntlm/; \
	done

# Runs the winbind backend on a member of a Samba Active Directory domain:
# starts a domain controller and a member in containers and runs the tests
# two times, with "winbind use default domain" set to yes and to no. CI runs
# it with .github/workflows/winbind-e2e.yml. Needs docker with the compose
# plugin; set DOCKER for another tool with the same command line, for
# example: make test-e2e DOCKER=podman (as root, see CONTRIBUTING.md)
NTLM_E2E_COMPOSE = $(DOCKER) compose -f '$(CURDIR)/cmd/auth/ntlm/testdata/e2e/compose.yaml'

.PHONY: test-e2e
test-e2e:
	@set -e; \
	trap 'status=$$?; \
		if [ $$status -ne 0 ]; then $(NTLM_E2E_COMPOSE) logs dc || true; fi; \
		$(NTLM_E2E_COMPOSE) down --volumes' EXIT; \
	$(NTLM_E2E_COMPOSE) build; \
	for default in yes no; do \
		echo "== winbind use default domain = $$default"; \
		$(NTLM_E2E_COMPOSE) run --rm -e RDPGW_TEST_USE_DEFAULT_DOMAIN=$$default member \
			go test -tags e2e -run E2E -count=1 -v ./cmd/auth/ntlm/; \
	done
# ------------------------------------------------------------------------------
#  clean

.PHONY: clean
clean:
	@rm -rf '$(BINDIR)' ./_dist

.PHONY: info
info:
	 @echo "Version:           ${VERSION}"
	 @echo "Git Tag:           ${GIT_TAG}"
	 @echo "Git Commit:        ${GIT_COMMIT}"
	 @echo "Git Tree State:    ${GIT_DIRTY}"

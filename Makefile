BINARY     := neo-login
CMD        := ./cmd/neo-login
LDFLAGS    := -s -w

TELEPORT_BIN    ?= /tmp/opencode/oss/teleport/teleport
TSH_BIN         ?= /tmp/opencode/oss/teleport/tsh
HARNESS_RUN_DIR ?= /tmp/opencode/neo-tsh-harness

.PHONY: all build test vet clean smoke-test help

all: build

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build stripped neo-login binary
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o ./$(BINARY) $(CMD)
	@ls -lh ./$(BINARY)

vet: ## Run go vet
	go vet ./...

test: vet ## Run go vet and all unit tests
	go test -v ./...

clean: ## Remove built binary
	rm -f ./$(BINARY)

smoke-test: ## Start local harness cluster, run official tsh baseline, and stop cluster
	@set -e; \
	trap 'HARNESS_RUN_DIR=$(HARNESS_RUN_DIR) ./client-spec/harness/stop-cluster.sh --clean' EXIT; \
	TELEPORT_BIN=$(TELEPORT_BIN) HARNESS_RUN_DIR=$(HARNESS_RUN_DIR) ./client-spec/harness/start-cluster.sh; \
	TSH_BIN=$(TSH_BIN) HARNESS_RUN_DIR=$(HARNESS_RUN_DIR) ./client-spec/harness/verify.sh \
		--adapter ./client-spec/harness/adapters/tsh_baseline.py \
		--binary "$(TSH_BIN)" \
		--env-file "$(HARNESS_RUN_DIR)/cluster.env" \
		--out ./baseline-report.json

SERVER := server
BINARY := dependency-guard-lsp

.PHONY: check lint lint-ext test test-ext tidy-check release-check fmt build install snapshot

check: tidy-check lint lint-ext test test-ext release-check

lint:
	cd $(SERVER) && golangci-lint run ./...

lint-ext:
	cargo fmt --check
	cargo clippy --target wasm32-wasip2 --all-targets -- -D warnings

test:
	cd $(SERVER) && go test -race -coverpkg=./internal/... ./...

test-ext:
	cargo test

tidy-check:
	cd $(SERVER) && go mod tidy -diff

release-check:
	goreleaser check --quiet

fmt:
	cd $(SERVER) && golangci-lint fmt ./...
	cargo fmt

build:
	cd $(SERVER) && go build -o bin/$(BINARY) ./cmd/$(BINARY)

install:
	cd $(SERVER) && go install ./cmd/$(BINARY)

snapshot:
	goreleaser release --snapshot --clean
	cd $(SERVER) && DEPENDENCY_GUARD_DIST=$(CURDIR)/dist go test -count=1 -run '^TestRelease' ./tests/cmd/$(BINARY)/

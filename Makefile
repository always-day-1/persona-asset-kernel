BINARY := persona-asset-kernel
BIN_DIR := bin

.PHONY: all build test privacy-check clean install-local

all: build test privacy-check

build:
	@mkdir -p $(BIN_DIR)
	go build -trimpath -o $(BIN_DIR)/$(BINARY) ./cmd/persona-asset-kernel

test:
	go test -v -race ./...

privacy-check:
	./scripts/privacy-check.sh --initial

install-local: build
	@mkdir -p $(HOME)/bin
	install -m 0755 $(BIN_DIR)/$(BINARY) $(HOME)/bin/$(BINARY)

clean:
	rm -rf $(BIN_DIR) coverage.out

.PHONY: build install uninstall clean test

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
BUILD_TIME := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -ldflags="-X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME) -s -w"
BINARY_NAME=llamaq

build:
	@echo "Building LlamaQ $(VERSION)..."
	go build $(LDFLAGS) -trimpath -o $(BINARY_NAME) ./cmd/llamaq/

# Cross-compile for all supported platforms
release:
	@echo "Building release binaries $(VERSION)..."
	GOOS=linux  GOARCH=amd64 go build $(LDFLAGS) -trimpath -o dist/llamaq-linux-amd64  ./cmd/llamaq/
	GOOS=linux  GOARCH=arm64 go build $(LDFLAGS) -trimpath -o dist/llamaq-linux-arm64  ./cmd/llamaq/
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -trimpath -o dist/llamaq-darwin-arm64 ./cmd/llamaq/
	@echo "Binaries in dist/"

test:
	go test -race -count=1 -timeout=120s ./...

install: build
	@echo "Installing LlamaQ systemd service..."
	install -m 755 $(BINARY_NAME) /usr/local/bin/llamaq
	install -m 644 llamaq.service /etc/systemd/system/llamaq.service
	systemctl daemon-reload
	systemctl enable llamaq.service
	systemctl start llamaq.service
	@echo "LlamaQ successfully installed! Run 'llamaq setup' to configure."

uninstall:
	@echo "Uninstalling LlamaQ systemd service..."
	systemctl stop llamaq.service || true
	systemctl disable llamaq.service || true
	rm -f /etc/systemd/system/llamaq.service
	rm -f /usr/local/bin/llamaq
	systemctl daemon-reload
	@echo "LlamaQ successfully uninstalled!"

clean:
	rm -f $(BINARY_NAME) llamaq-linux llamaq-mac
	rm -rf dist/

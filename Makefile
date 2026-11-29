GO ?= go
VERSION ?= 0.1.1
LDFLAGS := -s -w -X github.com/mborchuk/ai-filesystem-access/internal/mcpserver.Version=$(VERSION)

.PHONY: build test test-short race vet fmt lint vuln schemas cross check

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/files-mcp ./cmd/files-mcp

test:
	$(GO) test -count=1 ./...

test-short:
	$(GO) test -short ./...

race:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...
	GOOS=linux $(GO) vet ./...
	GOOS=windows $(GO) vet ./...

fmt:
	gofmt -l -w .

lint: vet
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

schemas:
	UPDATE_SCHEMAS=1 $(GO) test ./tests/integration -run Snapshot -count=1

cross:
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/files-mcp-linux-amd64 ./cmd/files-mcp
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/files-mcp-linux-arm64 ./cmd/files-mcp
	GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/files-mcp-darwin-arm64 ./cmd/files-mcp
	GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/files-mcp-darwin-amd64 ./cmd/files-mcp
	GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/files-mcp-windows-amd64.exe ./cmd/files-mcp

check: lint race vuln

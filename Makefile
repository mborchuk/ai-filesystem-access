GO ?= go
VERSION ?= 0.2.0
LDFLAGS := -s -w -X github.com/mborchuk/ai-filesystem-access/internal/mcpserver.Version=$(VERSION)

.PHONY: build test test-short race vet fmt lint vuln schemas cross check

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ai-filesystem-access ./cmd/ai-filesystem-access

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
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ai-filesystem-access-linux-amd64 ./cmd/ai-filesystem-access
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ai-filesystem-access-linux-arm64 ./cmd/ai-filesystem-access
	GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ai-filesystem-access-darwin-arm64 ./cmd/ai-filesystem-access
	GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ai-filesystem-access-darwin-amd64 ./cmd/ai-filesystem-access
	GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ai-filesystem-access-windows-amd64.exe ./cmd/ai-filesystem-access

check: lint race vuln

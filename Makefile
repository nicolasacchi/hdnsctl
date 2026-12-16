BINARY  := hdnsctl
MODULE  := github.com/nicolasacchi/hdnsctl
VERSION ?= dev
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE    := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: build install test test-race lint vet fmt clean completions release snapshot

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) .

install:
	go install -trimpath -ldflags '$(LDFLAGS)' .

test:
	go test ./... -count=1

test-race:
	go test ./... -count=1 -race

lint:
	golangci-lint run ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -f $(BINARY)
	rm -rf dist completions

completions: build
	@mkdir -p completions
	./$(BINARY) completion bash > completions/$(BINARY).bash
	./$(BINARY) completion zsh > completions/_$(BINARY)
	./$(BINARY) completion fish > completions/$(BINARY).fish

release:
	goreleaser release --clean

snapshot:
	goreleaser release --snapshot --clean

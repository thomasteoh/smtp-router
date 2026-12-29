VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all build test lint vuln fmt run image

all: lint test build

build:
	go build -trimpath -ldflags "-X main.version=$(VERSION)" -o smtp-router ./cmd/smtp-router

test:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run make fmt"; exit 1; }
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
	go run github.com/securego/gosec/v2/cmd/gosec@v2.31.0 -quiet ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

fmt:
	gofmt -w .

run: build
	./smtp-router serve -config config.json -smtp-addr :2525

image:
	docker build --build-arg VERSION=$(VERSION) -t smtp-router .

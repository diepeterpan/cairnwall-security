SHELL := /bin/bash
PATH := $(HOME)/.local/go/bin:$(HOME)/go/bin:$(PATH)
export PATH

VERSION ?= 0.3.0
LDFLAGS := -s -w -X github.com/diepeterpan/cairnwall/internal/version.Version=$(VERSION)

.PHONY: all proto sqlc web build test lint clean docker-test-target

all: proto sqlc web build

proto:
	buf generate

sqlc:
	sqlc generate

web:
	cd web && npm ci && npm run build

build: build-server build-agent

build-server:
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o bin/cairnwall-server ./cmd/server
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o bin/cairnwall-ctl ./cmd/cairnwall-ctl

build-agent:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/cairnwall-agent-linux-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/cairnwall-agent-linux-arm64 ./cmd/agent

test:
	go test -race ./...
	cd web && npm run typecheck

clean:
	rm -rf bin/ web/dist/

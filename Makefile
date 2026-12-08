.PHONY: build build-desktop test clean lint coverage test-coverage docker-dev docker-test docker-lint docker-clean

BINARY_NAME=rampart
VERSION=$(shell cat VERSION)
BUILD_DIR=bin
LDFLAGS=-ldflags "-s -w -X main.versionFlag=$(VERSION)"

# 2026-12-07 doctrine: 90% per-package coverage is a universal hard floor —
# NO exemptions. cmd/rampart (extracted run() seams) and internal/tray
# (build-tag backend) both meet the floor, so the old COVERAGE_EXCLUDE list
# is retired; the gate is scripts/check-package-coverage.sh.
COVERAGE_EXCLUDE=

build:
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/rampart

# Desktop build: compiles the real systray backend (-tags tray, needs CGO +
# GUI libs on Linux; native on macOS/Windows). The default `build` target
# and the Docker image stay headless on purpose (tray stub reports clearly).
build-desktop:
	CGO_ENABLED=1 go build -tags tray $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/rampart

test:
	go test -v -race ./...

coverage:
	go test -coverprofile=coverage.out -covermode=atomic ./...
	@echo "=== Coverage by Package ==="
	@go tool cover -func=coverage.out | grep -E '^github.com|^total'
	@echo ""
	@echo "=== Total Coverage ==="
	@go tool cover -func=coverage.out | grep total

test-coverage:
	@mkdir -p build
	@echo ""
	@echo "=== Per-package coverage gate (90% hard floor, no exemptions) ==="
	@go test -count=1 -cover ./... 2>&1 | tee build/test-output.txt
	@scripts/check-package-coverage.sh build/test-output.txt

lint:
	gofmt -l -s .
	golangci-lint run ./...

clean:
	rm -rf $(BUILD_DIR)

run: build
	./$(BUILD_DIR)/$(BINARY_NAME)

# Docker Development
docker-dev:
	docker-compose -f docker-compose.dev.yml up

docker-test:
	docker-compose -f docker-compose.dev.yml run --rm test

docker-lint:
	docker-compose -f docker-compose.dev.yml run --rm lint

docker-build:
	docker-compose -f docker-compose.dev.yml run --rm build

docker-shell:
	docker-compose -f docker-compose.dev.yml exec rampart bash

docker-clean:
	docker-compose -f docker-compose.dev.yml down -v
	docker system prune -f

# Development helpers
dev:
	@echo "Starting development environment with hot-reload..."
	@air -c .air.toml

mock-api:
	docker-compose -f docker-compose.dev.yml --profile mock up mock-ai-api

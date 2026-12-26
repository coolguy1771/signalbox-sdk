# renovate: datasource=go depName=golang.org/x/vuln
GOVULNCHECK_VERSION := v1.11.0

.DEFAULT_GOAL := check
.PHONY: check build test lint vuln tidy

check: lint test vuln ## Everything CI runs

build:
	go build ./...

test:
	go test -race ./...

lint:
	golangci-lint run --allow-parallel-runners
	go mod tidy -diff

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

tidy:
	go mod tidy

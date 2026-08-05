SHELL := /bin/sh

GO         ?= go
COMPOSE    ?= docker compose
COMPOSE_FILE ?= deploy/docker-compose.yml

BIN_DIR    ?= bin

.PHONY: help tidy build server client test fmt vet compose-up compose-down compose-logs compose-run-client health

help:
	@echo "targets:"
	@echo "  tidy                 - go mod tidy"
	@echo "  fmt vet              - go fmt / go vet"
	@echo "  build                - build server+client binaries to ./bin"
	@echo "  server client        - build individual binaries"
	@echo "  compose-up           - docker compose up --build (server only by default)"
	@echo "  compose-run-client   - run the one-shot client against the running stack"
	@echo "  compose-down         - tear down stack"
	@echo "  compose-logs         - tail logs"
	@echo "  health               - curl server /health"

tidy:
	$(GO) mod tidy

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

build: server client

server:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/server ./cmd/server

client:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/client ./cmd/client

compose-up:
	$(COMPOSE) -f $(COMPOSE_FILE) up -d --build server

compose-down:
	$(COMPOSE) -f $(COMPOSE_FILE) down

compose-logs:
	$(COMPOSE) -f $(COMPOSE_FILE) logs -f

compose-run-client:
	$(COMPOSE) -f $(COMPOSE_FILE) run --rm client

health:
	curl -sS http://127.0.0.1:8080/health

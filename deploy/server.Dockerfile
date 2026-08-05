# syntax=docker/dockerfile:1.7

# ============================================================
# Stage 1: build a static, fully-stripped binary
# ============================================================
FROM golang:1.22-alpine AS builder

# git is needed only if we ever switch to module proxies that need it
RUN apk add --no-cache ca-certificates git

WORKDIR /src

# Cache go.mod/go.sum first for fast incremental builds
COPY go.mod go.sum* ./
RUN go mod download

# Copy source
COPY cmd/      cmd/
COPY internal/ internal/

# Build a fully static, stripped binary
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64
RUN go build -trimpath -ldflags="-s -w -buildid=" -o /out/server  ./cmd/server && \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/client  ./cmd/client

# ============================================================
# Stage 2: minimal runtime
# ============================================================
# Distroless: no shell, no package manager. We ship a tiny wait-for
# helper as a separate busybox-based image (see client.Dockerfile)
# so the server itself stays as locked-down as possible.
FROM gcr.io/distroless/static-debian12:nonroot AS server

COPY --from=builder /out/server /server
COPY configs/rules.yaml /etc/banner-fp/rules.yaml

USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/server"]

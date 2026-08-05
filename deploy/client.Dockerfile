# syntax=docker/dockerfile:1.7

# ============================================================
# Stage 1: build static binary
# ============================================================
FROM golang:1.22-alpine AS builder
RUN apk add --no-cache ca-certificates git
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY cmd/      cmd/
COPY internal/ internal/
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64
RUN go build -trimpath -ldflags="-s -w -buildid=" -o /out/client ./cmd/client

# ============================================================
# Stage 2: minimal runtime with tiny wait-for helper
# ============================================================
# We use alpine (not distroless) here ONLY because the client needs
# a shell to run the wait-for.sh helper. The user is still nonroot.
FROM alpine:3.20

RUN apk add --no-cache ca-certificates bash curl && \
    addgroup -S app && adduser -S -G app -u 10001 app

COPY --from=builder /out/client /usr/local/bin/client
COPY scripts/wait-for.sh /usr/local/bin/wait-for
RUN chmod +x /usr/local/bin/wait-for

USER app
WORKDIR /home/app

ENTRYPOINT ["/usr/local/bin/wait-for", "server:8080", "--", "/usr/local/bin/client"]

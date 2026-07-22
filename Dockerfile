# ---- Build stage ----
FROM golang:1.22-bookworm AS builder

# mattn/go-sqlite3 uses cgo, so we need a C toolchain.
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Vendored dependencies are checked into the repo (vendor/), so the
# build never needs network access — reproducible and fast.
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal

ENV CGO_ENABLED=1
RUN go build -mod=vendor -o /out/cli-login-system ./cmd

# ---- Runtime stage ----
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash appuser

COPY --from=builder /out/cli-login-system /usr/local/bin/cli-login-system

# SQLite database lives here; mount a volume at this path to persist
# data across container restarts (see docker-compose.yml).
RUN mkdir -p /data && chown appuser:appuser /data
VOLUME ["/data"]

ENV DB_PATH=/data/app.db

USER appuser
WORKDIR /home/appuser

ENTRYPOINT ["cli-login-system"]

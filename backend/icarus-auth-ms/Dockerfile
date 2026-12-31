# syntax=docker/dockerfile:1
# icarus-auth-ms: static Go binary on a distroless, non-root runtime image.
# Build from this directory:  docker build -t icarus-auth-ms:local .

FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/auth-server ./cmd/auth-server
# Writable state lives only in these directories (mount volumes over them).
RUN mkdir -p /app/data /app/keys

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/auth-server /app/auth-server
COPY --from=builder --chown=65532:65532 /app/ /app/
USER 65532:65532
ENV PORT=8080 \
    KEYS_DIR=/app/keys \
    DATABASE_PATH=/app/data/auth.db
EXPOSE 8080
ENTRYPOINT ["/app/auth-server"]

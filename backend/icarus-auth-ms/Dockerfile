# syntax=docker/dockerfile:1
# icarus-auth-ms: static Go binary on a distroless, non-root runtime image.
# Build from backend/ (it needs ../icarus-common):  docker build -f icarus-auth-ms/Dockerfile -t icarus-auth-ms:local .

FROM golang:1.26-alpine AS builder
# go.mod has "replace icarus-common => ../icarus-common", so keep that layout.
WORKDIR /src/icarus-auth-ms
COPY icarus-common/go.mod icarus-common/go.sum /src/icarus-common/
COPY icarus-auth-ms/go.mod icarus-auth-ms/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY icarus-common /src/icarus-common
COPY icarus-auth-ms .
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

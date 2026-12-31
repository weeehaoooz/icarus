# syntax=docker/dockerfile:1
# icarus-admin-ms: static Go binary on a distroless, non-root runtime image.
# Build from this directory:  docker build -t icarus-admin-ms:local .

FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/admin-server ./cmd/admin-server
# Writable state lives only in these directories (mount volumes over them).
RUN mkdir -p /app/data

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/admin-server /app/admin-server
COPY --from=builder --chown=65532:65532 /app/ /app/
USER 65532:65532
ENV PORT=8081 \
    DATABASE_PATH=/app/data/platform.db
EXPOSE 8081
ENTRYPOINT ["/app/admin-server"]

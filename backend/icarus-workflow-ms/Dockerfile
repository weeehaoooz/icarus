# syntax=docker/dockerfile:1
# icarus-workflow-ms: static Go binary on a distroless, non-root runtime image.
# Build from backend/ (it needs ../icarus-common):  docker build -f icarus-workflow-ms/Dockerfile -t icarus-workflow-ms:local .

FROM golang:1.26-alpine AS builder
# go.mod has "replace icarus-common => ../icarus-common", so keep that layout.
WORKDIR /src/icarus-workflow-ms
COPY icarus-common/go.mod icarus-common/go.sum /src/icarus-common/
COPY icarus-workflow-ms/go.mod icarus-workflow-ms/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY icarus-common /src/icarus-common
COPY icarus-workflow-ms .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/workflow-server ./cmd/workflow-server
# Writable state lives only in these directories (mount volumes over them).
RUN mkdir -p /app/data

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/workflow-server /app/workflow-server
COPY --from=builder --chown=65532:65532 /app/ /app/
USER 65532:65532
ENV PORT=8082 \
    DATABASE_PATH=/app/data/workflow.db
EXPOSE 8082
ENTRYPOINT ["/app/workflow-server"]

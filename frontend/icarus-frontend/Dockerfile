# syntax=docker/dockerfile:1
# icarus-frontend: Angular build served by unprivileged nginx, which also routes
# /api/{auth,admin,workflow}/* to the backend services (see docker/default.conf.template).
# Build from this directory:  docker build -t icarus-frontend:local .

FROM node:24-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY . .
RUN npm run build:helm

FROM nginxinc/nginx-unprivileged:stable-alpine
# Upstreams are filled in at container start by the image's envsubst templating.
ENV AUTH_MS_UPSTREAM=icarus-auth-ms:8080 \
    ADMIN_MS_UPSTREAM=icarus-admin-ms:8081 \
    WORKFLOW_MS_UPSTREAM=icarus-workflow-ms:8082
COPY docker/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=builder /app/dist/crm/browser /usr/share/nginx/html
EXPOSE 8080

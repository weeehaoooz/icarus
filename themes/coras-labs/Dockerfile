# Keycloak with the Coras Labs login theme. Maven (needed by Keycloakify) runs in here, not on the host.
FROM node:24-bookworm AS theme
RUN apt-get update && apt-get install -y --no-install-recommends maven
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build-keycloak-theme

FROM quay.io/keycloak/keycloak:26.8.4
COPY --from=theme /app/build_keycloak/coras-labs-theme.jar /opt/keycloak/providers/

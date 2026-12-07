FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY tsconfig.json src ./
COPY vite*.config.ts index.html extension.html ./
COPY public ./public
RUN npm run build:daemon

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
# Default to loopback; for LAN/cloud exposure set AGENT_VAULT_HOST=0.0.0.0
# together with AGENT_VAULT_TLS_CERT and AGENT_VAULT_TLS_KEY (or put TLS reverse proxy in front).
ENV AGENT_VAULT_HOST=127.0.0.1
ENV AGENT_VAULT_PORT=8787
ENV AGENT_VAULT_PATH=/data/vault.json
ENV AGENT_VAULT_DISABLE_KEYCHAIN=1

RUN addgroup -S vault && adduser -S vault -G vault && mkdir -p /data && chown vault:vault /data
COPY --from=builder /app/dist-daemon/server.mjs /app/dist-daemon/server.mjs
COPY --from=builder /app/node_modules /app/node_modules

USER vault
VOLUME ["/data"]
EXPOSE 8787

CMD ["node", "/app/dist-daemon/server.mjs"]

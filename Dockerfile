FROM node:22.12.0-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json packages ./packages/
COPY vite.config.ts index.html ./
RUN npm run build:daemon && npm prune --omit=dev

FROM node:22.12.0-alpine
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

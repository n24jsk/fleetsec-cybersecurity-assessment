# Multi-stage hardened Dockerfile - pinned Alpine 3.21 & Node 22 LTS (no :latest)
FROM node:22-alpine3.21 AS builder

WORKDIR /usr/src/app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM node:22-alpine3.21

WORKDIR /usr/src/app

# Patch OS packages (OpenSSL/libcrypto3) and strip package managers from runtime surface
RUN apk upgrade --no-cache && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /opt/yarn*

COPY --from=builder /usr/src/app/node_modules ./node_modules
COPY package.json openapi.yaml ./
COPY data ./data
COPY src ./src

# Drop root privileges
RUN chown -R node:node /usr/src/app
USER node

ENV NODE_ENV=production
ENV PORT=3000

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/health || exit 1

CMD ["node", "src/index.js"]

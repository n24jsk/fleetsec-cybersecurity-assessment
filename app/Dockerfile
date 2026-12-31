# Base image pinned to exact Node 20 LTS Alpine version (no :latest tag)
FROM node:20.18.1-alpine3.20

WORKDIR /usr/src/app

# Install production dependencies deterministically
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev || npm install --omit=dev

# Copy application source
COPY openapi.yaml ./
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

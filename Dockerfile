FROM node:24-alpine

RUN apk add --no-cache ripgrep

WORKDIR /app

COPY package.json ./
COPY assets ./assets
COPY src ./src
COPY cli ./cli

RUN mkdir -p /data && chown -R node:node /app /data

ENV HOST=0.0.0.0 \
    PORT=8787 \
    DATA_DIR=/data \
    MCP_PROFILE=compact \
    REDACTION_ENABLED=true \
    MCP_INLINE_BUDGET_BYTES=8800

EXPOSE 8787
VOLUME ["/data"]

USER node

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8787) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server.mjs"]

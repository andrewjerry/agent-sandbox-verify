# syntax=docker/dockerfile:1.7

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS runtime
LABEL org.opencontainers.image.source="https://github.com/andrewjerry/agent-sandbox-verify" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Empirical runtime security verification harness for containerized AI agent sandboxes."
RUN apk upgrade --no-cache && addgroup -S verifier && adduser -S -G verifier verifier
WORKDIR /app

COPY --from=build /app/package.json ./
COPY --from=build /app/dist ./dist
COPY scripts/sandbox-smoke-test.sh ./scripts/sandbox-smoke-test.sh
RUN chmod +x ./scripts/sandbox-smoke-test.sh && \
    mkdir -p /workspace && chown verifier:verifier /workspace && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg

USER verifier
ENV NODE_ENV=production
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--workspace", "/workspace", "--format", "json"]

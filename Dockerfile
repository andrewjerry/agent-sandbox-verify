# syntax=docker/dockerfile:1.7

FROM node:26-alpine AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build

FROM node:26-alpine AS runtime
RUN addgroup -S verifier && adduser -S -G verifier verifier
WORKDIR /app

COPY --from=build /app/package.json ./
COPY --from=build /app/dist ./dist
COPY scripts/sandbox-smoke-test.sh ./scripts/sandbox-smoke-test.sh
RUN chmod +x ./scripts/sandbox-smoke-test.sh && \
    mkdir -p /workspace && chown verifier:verifier /workspace

USER verifier
ENV NODE_ENV=production
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--workspace", "/workspace", "--format", "json"]

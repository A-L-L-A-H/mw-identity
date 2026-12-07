FROM oven/bun:1.4.5-alpine AS base
WORKDIR /app
RUN apk add --no-cache ca-certificates tzdata
ENV NODE_ENV=production

FROM base AS deps
COPY package.json bun.lock* ./
RUN bun install --frozen-lockfile --production=false

FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN bun run typecheck

FROM base AS runner
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/src ./src
COPY --from=builder /app/packages ./packages
COPY --from=builder /app/package.json ./
COPY --from=builder /app/tsconfig.json ./
USER bun
EXPOSE 4300
CMD ["bun", "src/server.ts"]

import Fastify from 'fastify';
import cors from '@fastify/cors';
import formbody from '@fastify/formbody';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import { TypeBoxValidatorCompiler } from '@fastify/type-provider-typebox';
import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { createRLSClientFromPool } from '@allah/rls';
import { loadConfig } from './config.ts';
import type { AppConfig } from './config.ts';
import type { DbPool } from './db/pool.ts';
import { runMigrations } from './db/migrate.ts';
import { ensureSigningKey, retireOldKeys } from './keys.ts';
import { errorEnvelope, HttpError } from './errors.ts';
import { registerJwksRoutes } from './routes/jwks.ts';
import { registerOAuthRoutes } from './routes/oauth.ts';
import { registerApikeyRoutes } from './routes/apikeys.ts';
import { registerAdminRoutes } from './routes/admin.ts';

export interface AppOptions {
  config?: AppConfig;
  pool?: DbPool;
  /** Skip migrations when the caller already prepared the schema (tests). */
  skipMigrations?: boolean;
}

export async function buildApp(options: AppOptions = {}) {
  const config = options.config ?? loadConfig();
  const pool = options.pool ?? (new Pool({ connectionString: config.databaseUrl, max: 20 }) as unknown as DbPool);

  if (!options.skipMigrations) {
    const migrationUrl = config.migrationDatabaseUrl ?? config.databaseUrl;
    if (migrationUrl && migrationUrl !== config.databaseUrl) {
      const migrationPool = new Pool({ connectionString: migrationUrl, max: 1 }) as unknown as DbPool;
      await runMigrations(migrationPool);
      if (config.appRolePassword) {
        // The app role is created without a password by schema.sql; set it from env.
        const escaped = config.appRolePassword.replace(/'/g, "''");
        await migrationPool.query(`ALTER ROLE mw_identity_app WITH LOGIN PASSWORD '${escaped}'`);
      }
      await migrationPool.end();
    } else if (!options.pool) {
      await runMigrations(pool);
    }
  }

  let activeKey = await ensureSigningKey(pool, config.keyRotationDays);
  await retireOldKeys(pool);
  const rls = createRLSClientFromPool(pool, { requireUuid: true });

  const app = Fastify({ logger: false, trustProxy: true, bodyLimit: 2 * 1024 * 1024 });
  app.setValidatorCompiler(TypeBoxValidatorCompiler);

  app.addHook('onRequest', async (request, reply) => {
    const incoming = request.headers['x-request-id'];
    const requestId = typeof incoming === 'string' && incoming.length > 0 && incoming.length <= 128 ? incoming : randomUUID();
    (request as { mwRequestId?: string }).mwRequestId = requestId;
    reply.header('x-request-id', requestId);
  });

  app.setErrorHandler((error, request, reply) => {
    const requestId = (request as { mwRequestId?: string }).mwRequestId ?? randomUUID();
    if (process.env.IDENTITY_DEBUG === 'true' && !(error instanceof HttpError)) {
      console.error('[mw-identity]', request.method, request.url, error);
    }
    if (error instanceof HttpError) {
      return reply.code(error.status).send(errorEnvelope(error.code, error.message, requestId, error.details));
    }
    const typed = error as Error & { statusCode?: number; validation?: unknown };
    const status = typeof typed.statusCode === 'number' && typed.statusCode >= 400 && typed.statusCode < 600 ? typed.statusCode : 500;
    const code = status === 400 ? 'VALIDATION_ERROR' : status === 401 ? 'UNAUTHORIZED' : status === 403 ? 'FORBIDDEN' : status === 404 ? 'NOT_FOUND' : status === 429 ? 'RATE_LIMITED' : 'INTERNAL_ERROR';
    const message = status === 500 ? 'Internal error' : typed.message;
    return reply.code(status).send(errorEnvelope(code, message, requestId, typed.validation));
  });

  await app.register(cors, {
    origin: [...config.corsOrigins],
    credentials: true,
    methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-Id', 'X-Bootstrap-Token'],
    exposedHeaders: ['X-Request-Id'],
    strictPreflight: false,
  });
  await app.register(formbody);

  await app.register(swagger, {
    openapi: {
      openapi: '3.1.0',
      info: {
        title: 'mw-identity API',
        version: '0.1.0',
        description: 'Centralized multi-tenant identity, OAuth2/OIDC and scoped API-key service for the A-L-L-A-H ecosystem.',
      },
      servers: [{ url: config.issuer }],
      components: { securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } } },
      tags: [
        { name: 'oidc', description: 'OAuth2 / OpenID Connect' },
        { name: 'apikeys', description: 'Scoped API keys' },
        { name: 'admin', description: 'Tenant administration' },
      ],
    },
  });
  await app.register(swaggerUi, { routePrefix: '/docs' });

  app.get('/health', async () => ({ status: 'ok', uptime: process.uptime(), kid: activeKey.kid }));
  app.get('/openapi.json', async () => app.swagger());

  registerJwksRoutes(app, pool);
  registerOAuthRoutes(app, { pool, rls, config, getKey: () => activeKey });
  registerApikeyRoutes(app, { pool, rls, config });
  registerAdminRoutes(app, {
    pool,
    rls,
    config,
    getKey: () => activeKey,
    setKey: (next) => {
      activeKey = next;
    },
  });

  const rotationTimer = setInterval(() => {
    retireOldKeys(pool).catch(() => undefined);
  }, 24 * 60 * 60 * 1000);
  rotationTimer.unref?.();

  return {
    app,
    pool,
    config,
    get key() {
      return activeKey;
    },
    close: async () => {
      clearInterval(rotationTimer);
      await app.close();
      await pool.end();
    },
  };
}

if (import.meta.main) {
  const built = await buildApp();
  const shutdown = async () => {
    await built.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  await built.app.listen({ port: built.config.port, host: built.config.host });
  console.log(`mw-identity listening on ${built.config.host}:${built.config.port}`);
}

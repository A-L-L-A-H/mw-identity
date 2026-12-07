import { randomBytes } from 'node:crypto';

export interface AppConfig {
  readonly isProduction: boolean;
  readonly isTest: boolean;
  readonly port: number;
  readonly host: string;
  readonly databaseUrl: string;
  readonly migrationDatabaseUrl: string | null;
  readonly appRolePassword: string | null;
  readonly redisUrl: string | null;
  readonly issuer: string;
  readonly audience: string;
  readonly accessTokenTtl: number;
  readonly refreshTokenTtl: number;
  readonly keyRotationDays: number;
  readonly corsOrigins: readonly string[];
  readonly bootstrapAdminToken: string | null;
}

export function loadConfig(envSource: NodeJS.ProcessEnv = process.env): AppConfig {
  const mode = envSource.NODE_ENV ?? 'development';
  const isProduction = mode === 'production';
  const isTest = mode === 'test';

  return {
    isProduction,
    isTest,
    port: Number(envSource.PORT ?? 4300),
    host: envSource.HOST ?? '0.0.0.0',
    databaseUrl: envSource.DATABASE_URL ?? '',
    migrationDatabaseUrl: envSource.MIGRATION_DATABASE_URL ?? null,
    appRolePassword: envSource.POSTGRES_APP_PASSWORD ?? null,
    redisUrl: envSource.REDIS_URL ?? null,
    issuer: envSource.ISSUER ?? (isProduction ? (() => { throw new Error('ISSUER required in production'); })() : 'http://localhost:4300'),
    audience: envSource.AUDIENCE ?? 'mw-identity',
    accessTokenTtl: Number(envSource.ACCESS_TOKEN_TTL ?? 900),
    refreshTokenTtl: Number(envSource.REFRESH_TOKEN_TTL ?? 2592000),
    keyRotationDays: Number(envSource.KEY_ROTATION_DAYS ?? 30),
    corsOrigins: (envSource.CORS_ORIGINS ?? 'http://localhost:3000').split(',').map(s => s.trim()).filter(Boolean),
    bootstrapAdminToken: envSource.BOOTSTRAP_ADMIN_TOKEN ?? null,
  };
}

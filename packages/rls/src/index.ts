import { Pool } from 'pg';
import type { PoolConfig } from 'pg';

export interface QueryResultLike<R = Record<string, unknown>> {
  rows: R[];
  rowCount?: number | null;
}

export interface RLSQueryable {
  query<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<QueryResultLike<R>>;
  queryOne<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<R | null>;
  queryMany<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<R[]>;
}

export interface PoolLike {
  query<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<QueryResultLike<R>>;
  connect(): Promise<{
    query<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<QueryResultLike<R>>;
    release(): void;
  }>;
  end(): Promise<void>;
}

export interface TenantContext {
  tenantId: string;
  userId?: string;
  requestId?: string;
}

export interface RLSClientConfig extends PoolConfig {
  defaultTenantId?: string;
}

export class TenantContextError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TenantContextError';
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function assertValidTenantId(tenantId: string | null | undefined, requireUuid = false): string {
  if (!tenantId || typeof tenantId !== 'string' || tenantId.trim().length === 0) {
    throw new TenantContextError('Tenant context required: provide tenantId or configure defaultTenantId');
  }
  const trimmed = tenantId.trim();
  if (requireUuid && !UUID_RE.test(trimmed)) {
    throw new TenantContextError('Invalid tenantId format: expected UUID');
  }
  return trimmed;
}

export class RLSClient {
  private readonly pool: PoolLike;
  private readonly defaultTenantId: string | null;
  private readonly requireUuid: boolean;

  constructor(poolOrConfig: PoolLike | RLSClientConfig, opts?: { defaultTenantId?: string; requireUuid?: boolean }) {
    if ('connect' in poolOrConfig && typeof poolOrConfig.connect === 'function') {
      this.pool = poolOrConfig;
      this.defaultTenantId = opts?.defaultTenantId ?? null;
      this.requireUuid = opts?.requireUuid ?? false;
    } else {
      const cfg = poolOrConfig as RLSClientConfig;
      this.pool = new Pool(cfg) as unknown as PoolLike;
      this.defaultTenantId = opts?.defaultTenantId ?? cfg.defaultTenantId ?? null;
      this.requireUuid = opts?.requireUuid ?? false;
    }
  }

  /** Runs fn inside a Postgres transaction with transaction-local app.tenant_id set via set_config. */
  async withTenant<T>(context: TenantContext, fn: (tx: RLSQueryable) => Promise<T>): Promise<T> {
    const tenantId = assertValidTenantId(context.tenantId || this.defaultTenantId, this.requireUuid);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      if (context.userId) {
        await client.query(`SELECT set_config('app.user_id', $1, true)`, [context.userId]);
      }
      if (context.requestId) {
        await client.query(`SELECT set_config('app.request_id', $1, true)`, [context.requestId]);
      }

      const tx: RLSQueryable = {
        query: <R = Record<string, unknown>>(text: string, params?: unknown[]) => client.query<R>(text, params),
        queryOne: async <R = Record<string, unknown>>(text: string, params?: unknown[]) => {
          const res = await client.query<R>(text, params);
          return res.rows[0] ?? null;
        },
        queryMany: async <R = Record<string, unknown>>(text: string, params?: unknown[]) => {
          const res = await client.query<R>(text, params);
          return res.rows;
        },
      };

      const result = await fn(tx);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // ignore rollback error on broken connection
      }
      throw error;
    } finally {
      client.release();
    }
  }

  async query<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<QueryResultLike<R>> {
    return this.pool.query<R>(text, params);
  }

  async end(): Promise<void> {
    await this.pool.end();
  }

  getPool(): PoolLike {
    return this.pool;
  }
}

export function createRLSClient(config: RLSClientConfig, opts?: { requireUuid?: boolean }): RLSClient {
  return new RLSClient(config, opts);
}

export function createRLSClientFromPool(pool: PoolLike, opts?: { defaultTenantId?: string; requireUuid?: boolean }): RLSClient {
  return new RLSClient(pool, opts);
}

export function createRLSClientFromUrl(url: string, defaultTenantId?: string, opts?: { requireUuid?: boolean }): RLSClient {
  return new RLSClient({ connectionString: url, defaultTenantId }, opts);
}

/** Generates idempotent PostgreSQL RLS DDL for consumer tables scoped by tenant_id. */
export function buildRlsPolicySql(table: string, tenantColumn = 'tenant_id', appRole?: string): string {
  const safeTable = table.replace(/[^a-zA-Z0-9_]/g, '');
  const safeCol = tenantColumn.replace(/[^a-zA-Z0-9_]/g, '');
  const roleClause = appRole ? ` TO ${appRole.replace(/[^a-zA-Z0-9_]/g, '')}` : '';
  return [
    `ALTER TABLE ${safeTable} ENABLE ROW LEVEL SECURITY;`,
    `DROP POLICY IF EXISTS tenant_isolation_${safeTable} ON ${safeTable};`,
    `CREATE POLICY tenant_isolation_${safeTable} ON ${safeTable}${roleClause}` +
      ` USING (${safeCol}::text = current_setting('app.tenant_id', true))` +
      ` WITH CHECK (${safeCol}::text = current_setting('app.tenant_id', true));`,
  ].join('\n');
}

import type { FastifyInstance } from 'fastify';
import { Type } from 'typebox';
import type { DbPool } from '../db/pool.ts';
import type { RLSClient } from '@allah/rls';
import type { AppConfig } from '../config.ts';
import { authenticate, newApiKey, sha256Hex } from '../auth.ts';
import { appendAudit } from '../audit.ts';
import { fail } from '../errors.ts';

const CreateBody = Type.Object({
  app_id: Type.Optional(Type.String({ minLength: 1, maxLength: 64 })),
  label: Type.String({ minLength: 1, maxLength: 128 }),
  scopes: Type.Optional(Type.Array(Type.String())),
  expires_in_days: Type.Optional(Type.Number({ minimum: 1, maximum: 3650 })),
});

const IntrospectBody = Type.Object({
  token: Type.String({ minLength: 1 }),
});

interface ApikeyDeps {
  pool: DbPool;
  rls: RLSClient;
  config: AppConfig;
}

export function registerApikeyRoutes(app: FastifyInstance, deps: ApikeyDeps): void {
  const { pool, rls, config } = deps;

  // ---- mint a tenant/app-scoped key ----
  app.post('/v1/apikeys', { schema: { body: CreateBody } }, async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const body = request.body as { app_id?: string; label: string; scopes?: string[]; expires_in_days?: number };
    const { raw, hash, prefix, last4 } = newApiKey();
    const scopes = body.scopes ?? ['default'];

    const created = await rls.withTenant({ tenantId: ctx.tenantId, userId: ctx.userId }, async (tx) => {
      const res = await tx.query<{ id: string }>(
        `INSERT INTO api_keys (tenant_id, user_id, app_id, label, prefix, key_hash, last4, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $9::int IS NULL THEN NULL ELSE now() + ($9 || ' days')::interval END)
         RETURNING id`,
        [ctx.tenantId, ctx.userId, body.app_id ?? 'default', body.label, prefix, hash, last4, scopes, body.expires_in_days ?? null],
      );
      const id = res.rows[0]!.id;
      await appendAudit(tx, {
        tenantId: ctx.tenantId,
        actorId: ctx.userId,
        action: 'apikey_created',
        targetType: 'api_key',
        targetId: id,
        metadata: { label: body.label, app_id: body.app_id ?? 'default', scopes },
        debitAccount: 'apikey:nonexistent',
        creditAccount: `apikey:${id}:active`,
      });
      return id;
    });

    return { id: created, key: raw, label: body.label, prefix, last4, scopes, app_id: body.app_id ?? 'default' };
  });

  // ---- list keys (admins see all, members see their own) ----
  app.get('/v1/apikeys', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const isAdmin = ctx.role === 'owner' || ctx.role === 'admin';
    const keys = await rls.withTenant({ tenantId: ctx.tenantId, userId: ctx.userId }, (tx) =>
      tx.queryMany(
        `SELECT id, user_id, app_id, label, prefix, last4, scopes, status, expires_at, created_at, last_used_at
         FROM api_keys
         WHERE tenant_id = $1 AND ($2::boolean OR user_id = $3)
         ORDER BY created_at DESC`,
        [ctx.tenantId, isAdmin, ctx.userId],
      ),
    );
    return { keys };
  });

  app.delete('/v1/apikeys/:id', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { id } = request.params as { id: string };
    const isAdmin = ctx.role === 'owner' || ctx.role === 'admin';

    await rls.withTenant({ tenantId: ctx.tenantId, userId: ctx.userId }, async (tx) => {
      const res = await tx.query(
        `UPDATE api_keys SET status = 'revoked', revoked_at = now()
         WHERE id = $1 AND tenant_id = $2 AND ($3::boolean OR user_id = $4) AND status = 'active'
         RETURNING id`,
        [id, ctx.tenantId, isAdmin, ctx.userId],
      );
      if (!res.rows[0]) fail(404, 'NOT_FOUND', 'API key not found');
      await appendAudit(tx, {
        tenantId: ctx.tenantId,
        actorId: ctx.userId,
        action: 'apikey_revoked',
        targetType: 'api_key',
        targetId: id,
        metadata: {},
        debitAccount: 'apikey:active',
        creditAccount: 'apikey:revoked',
      });
    });
    return { ok: true };
  });

  // ---- public introspection for consumer apps ----
  app.post('/v1/apikeys/introspect', { schema: { body: IntrospectBody } }, async (request) => {
    const body = request.body as { token: string };
    const res = await pool.query<{
      key_id: string; tenant_id: string; tenant_slug: string; tenant_name: string; user_id: string;
      app_id: string; label: string; prefix: string; last4: string; scopes: string[]; expires_at: string | null;
    }>(`SELECT * FROM fn_introspect_api_key($1)`, [sha256Hex(body.token)]);
    const key = res.rows[0];
    if (!key) return { active: false };
    return {
      active: true,
      key_id: key.key_id,
      tenant_id: key.tenant_id,
      tenant_slug: key.tenant_slug,
      tenant_name: key.tenant_name,
      user_id: key.user_id,
      app_id: key.app_id,
      label: key.label,
      prefix: key.prefix,
      last4: key.last4,
      scopes: key.scopes,
      expires_at: key.expires_at,
    };
  });
}

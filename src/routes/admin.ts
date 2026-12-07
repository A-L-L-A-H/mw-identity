import type { FastifyInstance } from 'fastify';
import { Type } from 'typebox';
import type { DbPool } from '../db/pool.ts';
import type { RLSClient } from '@allah/rls';
import type { AppConfig } from '../config.ts';
import type { KeyMaterial } from '../auth.ts';
import { authenticate, newApiKey, requireTenantRole, safeEqualHex, signJwt } from '../auth.ts';
import { appendAudit } from '../audit.ts';
import { rotateSigningKey, retireOldKeys } from '../keys.ts';
import { fail } from '../errors.ts';

const EMAIL_PATTERN = '^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$';

const BootstrapBody = Type.Object({
  email: Type.String({ pattern: EMAIL_PATTERN, minLength: 3, maxLength: 254 }),
  password: Type.String({ minLength: 12 }),
  tenant_slug: Type.String({ pattern: '^[a-z0-9-]{3,64}$' }),
  tenant_name: Type.String({ minLength: 1, maxLength: 128 }),
});

const TenantCreateBody = Type.Object({
  slug: Type.String({ pattern: '^[a-z0-9-]{3,64}$' }),
  name: Type.String({ minLength: 1, maxLength: 128 }),
  settings: Type.Optional(Type.Record(Type.String(), Type.Unknown())),
});

const TenantUpdateBody = Type.Object({
  name: Type.Optional(Type.String({ minLength: 1, maxLength: 128 })),
  status: Type.Optional(Type.Union([Type.Literal('active'), Type.Literal('suspended'), Type.Literal('deleted')])),
  settings: Type.Optional(Type.Record(Type.String(), Type.Unknown())),
});

const InviteBody = Type.Object({
  email: Type.String({ pattern: EMAIL_PATTERN, minLength: 3, maxLength: 254 }),
  role: Type.Union([Type.Literal('owner'), Type.Literal('admin'), Type.Literal('member'), Type.Literal('viewer')]),
  name: Type.Optional(Type.String()),
});

const RoleBody = Type.Object({
  role: Type.Union([Type.Literal('owner'), Type.Literal('admin'), Type.Literal('member'), Type.Literal('viewer')]),
});

const TenantApikeyBody = Type.Object({
  user_id: Type.String({ minLength: 36, maxLength: 36 }),
  app_id: Type.Optional(Type.String({ minLength: 1, maxLength: 64 })),
  label: Type.String({ minLength: 1, maxLength: 128 }),
  scopes: Type.Optional(Type.Array(Type.String())),
  expires_in_days: Type.Optional(Type.Number({ minimum: 1, maximum: 3650 })),
});

interface AdminDeps {
  pool: DbPool;
  rls: RLSClient;
  config: AppConfig;
  getKey: () => KeyMaterial;
  setKey: (next: KeyMaterial) => void;
}

export function registerAdminRoutes(app: FastifyInstance, deps: AdminDeps): void {
  const { pool, rls, config, getKey, setKey } = deps;

  // ---- one-shot bootstrap ----
  app.post('/v1/bootstrap', { schema: { body: BootstrapBody } }, async (request) => {
    if (!config.bootstrapAdminToken) fail(404, 'BOOTSTRAP_DISABLED', 'Bootstrap is disabled');
    const provided = request.headers['x-bootstrap-token'];
    if (typeof provided !== 'string' || !safeEqualHex(provided, config.bootstrapAdminToken)) {
      fail(401, 'UNAUTHORIZED', 'Invalid bootstrap token');
    }
    const body = request.body as { email: string; password: string; tenant_slug: string; tenant_name: string };
    const hash = await Bun.password.hash(body.password, { algorithm: 'argon2id' });

    let created;
    try {
      created = await pool.query<{ user_id: string; tenant_id: string }>(`SELECT * FROM fn_claim_bootstrap($1, $2, $3, $4)`, [
        body.email,
        hash,
        body.tenant_slug,
        body.tenant_name,
      ]);
    } catch (error) {
      if ((error as Error).message.includes('BOOTSTRAP_LOCKED')) {
        fail(409, 'BOOTSTRAP_LOCKED', 'Bootstrap already claimed');
      }
      throw error;
    }
    const row = created.rows[0]!;
    const token = await signJwt(
      {
        sub: row.user_id,
        tid: row.tenant_id,
        role: 'owner',
        email: body.email.toLowerCase(),
        padmin: true,
        scope: 'admin tenant',
        typ: 'session',
      },
      getKey(),
      config.issuer,
      config.audience,
      config.accessTokenTtl,
    );
    return { ok: true, access_token: token, tenant_id: row.tenant_id, user_id: row.user_id };
  });

  // ---- tenants ----
  app.get('/v1/admin/tenants', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    if (ctx.platformAdmin) {
      const res = await pool.query(`SELECT id, slug, name, status, settings, created_at, updated_at FROM fn_list_all_tenants() ORDER BY created_at DESC`);
      return { tenants: res.rows };
    }
    const res = await pool.query(`SELECT * FROM fn_list_user_tenants($1)`, [ctx.userId]);
    return { tenants: res.rows };
  });

  app.post('/v1/admin/tenants', { schema: { body: TenantCreateBody } }, async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const body = request.body as { slug: string; name: string; settings?: Record<string, unknown> };
    let res;
    try {
      res = await pool.query(`SELECT * FROM fn_create_tenant_with_owner($1, $2, $3, $4::jsonb)`, [
        ctx.userId,
        body.slug,
        body.name,
        JSON.stringify(body.settings ?? {}),
      ]);
    } catch (error) {
      if ((error as Error).message.includes('TENANT_SLUG_EXISTS')) fail(409, 'TENANT_EXISTS', 'Slug already taken');
      throw error;
    }
    return res.rows[0];
  });

  app.get('/v1/admin/tenants/:id', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { id } = request.params as { id: string };
    await requireTenantRole(pool, ctx, id, ['owner', 'admin', 'member', 'viewer']);
    const row = await rls.withTenant({ tenantId: id, userId: ctx.userId }, (tx) =>
      tx.queryOne(`SELECT id, slug, name, status, settings, created_at, updated_at FROM tenants WHERE id = $1`, [id]),
    );
    if (!row) fail(404, 'NOT_FOUND', 'Tenant not found');
    return row;
  });

  app.patch('/v1/admin/tenants/:id', { schema: { body: TenantUpdateBody } }, async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { id } = request.params as { id: string };
    await requireTenantRole(pool, ctx, id, ['owner']);
    const body = request.body as { name?: string; status?: string; settings?: Record<string, unknown> };

    const row = await rls.withTenant({ tenantId: id, userId: ctx.userId }, async (tx) => {
      const sets: string[] = [];
      const values: unknown[] = [];
      let i = 1;
      if (body.name !== undefined) { sets.push(`name = $${i++}`); values.push(body.name); }
      if (body.status !== undefined) { sets.push(`status = $${i++}`); values.push(body.status); }
      if (body.settings !== undefined) { sets.push(`settings = $${i++}::jsonb`); values.push(JSON.stringify(body.settings)); }
      if (sets.length === 0) fail(400, 'NO_CHANGES', 'No fields to update');
      values.push(id);
      const res = await tx.query(`UPDATE tenants SET ${sets.join(', ')} WHERE id = $${i} RETURNING *`, values);
      await appendAudit(tx, {
        tenantId: id,
        actorId: ctx.userId,
        action: 'tenant_updated',
        targetType: 'tenant',
        targetId: id,
        metadata: body as Record<string, unknown>,
        debitAccount: 'tenant:previous_state',
        creditAccount: 'tenant:updated_state',
      });
      return res.rows[0];
    });
    return row;
  });

  app.delete('/v1/admin/tenants/:id', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { id } = request.params as { id: string };
    await requireTenantRole(pool, ctx, id, ['owner']);
    await rls.withTenant({ tenantId: id, userId: ctx.userId }, async (tx) => {
      await tx.query(`UPDATE tenants SET status = 'deleted' WHERE id = $1`, [id]);
      await appendAudit(tx, {
        tenantId: id,
        actorId: ctx.userId,
        action: 'tenant_deleted',
        targetType: 'tenant',
        targetId: id,
        metadata: {},
        debitAccount: 'tenant:active',
        creditAccount: 'tenant:deleted',
      });
    });
    return { ok: true };
  });

  // ---- members ----
  app.get('/v1/admin/tenants/:tenantId/members', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId } = request.params as { tenantId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin', 'member', 'viewer']);
    const members = await rls.withTenant({ tenantId, userId: ctx.userId }, (tx) =>
      tx.queryMany(
        `SELECT m.id, m.user_id, m.role, m.joined_at, m.invited_by, u.email, u.name, u.locale
         FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.tenant_id = $1 ORDER BY m.joined_at ASC`,
        [tenantId],
      ),
    );
    return { members };
  });

  app.post('/v1/admin/tenants/:tenantId/members', { schema: { body: InviteBody } }, async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId } = request.params as { tenantId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    const body = request.body as { email: string; role: 'owner' | 'admin' | 'member' | 'viewer' };

    const res = await pool.query<{ id: string; user_id: string; role: string }>(
      `SELECT * FROM fn_invite_or_link_user($1, $2, $3, $4::membership_role, $5)`,
      [tenantId, body.email, 'INVITE_PENDING', body.role, ctx.userId],
    );
    return res.rows[0];
  });

  app.patch('/v1/admin/tenants/:tenantId/members/:userId', { schema: { body: RoleBody } }, async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId, userId } = request.params as { tenantId: string; userId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    const { role } = request.body as { role: string };

    const row = await rls.withTenant({ tenantId, userId: ctx.userId }, async (tx) => {
      if (role !== 'owner') {
        const owners = await tx.queryMany<{ user_id: string }>(
          `SELECT user_id FROM memberships WHERE tenant_id = $1 AND role = 'owner'`,
          [tenantId],
        );
        if (owners.length === 1 && owners[0]!.user_id === userId) {
          fail(409, 'LAST_OWNER', 'Cannot demote the last owner of a tenant');
        }
      }
      const res = await tx.query(
        `UPDATE memberships SET role = $1::membership_role WHERE tenant_id = $2 AND user_id = $3 RETURNING *`,
        [role, tenantId, userId],
      );
      if (!res.rows[0]) fail(404, 'NOT_FOUND', 'Membership not found');
      await appendAudit(tx, {
        tenantId,
        actorId: ctx.userId,
        action: 'user_role_changed',
        targetType: 'membership',
        metadata: { user_id: userId, role },
        debitAccount: 'membership:previous_role',
        creditAccount: 'membership:new_role',
      });
      return res.rows[0];
    });
    return row;
  });

  app.delete('/v1/admin/tenants/:tenantId/members/:userId', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId, userId } = request.params as { tenantId: string; userId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    await rls.withTenant({ tenantId, userId: ctx.userId }, async (tx) => {
      const owners = await tx.queryMany<{ user_id: string }>(
        `SELECT user_id FROM memberships WHERE tenant_id = $1 AND role = 'owner'`,
        [tenantId],
      );
      if (owners.length === 1 && owners[0]!.user_id === userId) {
        fail(409, 'LAST_OWNER', 'Cannot remove the last owner of a tenant');
      }
      await tx.query(`DELETE FROM memberships WHERE tenant_id = $1 AND user_id = $2`, [tenantId, userId]);
      await appendAudit(tx, {
        tenantId,
        actorId: ctx.userId,
        action: 'user_removed',
        targetType: 'membership',
        metadata: { user_id: userId },
        debitAccount: 'membership:active',
        creditAccount: 'membership:removed',
      });
    });
    return { ok: true };
  });

  // ---- tenant-scoped API key administration ----
  app.get('/v1/admin/tenants/:tenantId/apikeys', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId } = request.params as { tenantId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    const keys = await rls.withTenant({ tenantId, userId: ctx.userId }, (tx) =>
      tx.queryMany(
        `SELECT id, user_id, app_id, label, prefix, last4, scopes, status, expires_at, created_at, last_used_at
         FROM api_keys WHERE tenant_id = $1 ORDER BY created_at DESC`,
        [tenantId],
      ),
    );
    return { keys };
  });

  app.post('/v1/admin/tenants/:tenantId/apikeys', { schema: { body: TenantApikeyBody } }, async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId } = request.params as { tenantId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    const body = request.body as { user_id: string; app_id?: string; label: string; scopes?: string[]; expires_in_days?: number };
    const member = await pool.query<{ role: string }>(`SELECT role FROM fn_check_membership($1, $2)`, [body.user_id, tenantId]);
    if (!member.rows[0]) fail(404, 'NOT_FOUND', 'Target user is not a member of this tenant');

    const { raw, hash, prefix, last4 } = newApiKey();
    const scopes = body.scopes ?? ['default'];
    const appId = body.app_id ?? 'default';

    const id = await rls.withTenant({ tenantId, userId: ctx.userId }, async (tx) => {
      const res = await tx.query<{ id: string }>(
        `INSERT INTO api_keys (tenant_id, user_id, app_id, label, prefix, key_hash, last4, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $9::int IS NULL THEN NULL ELSE now() + ($9 || ' days')::interval END)
         RETURNING id`,
        [tenantId, body.user_id, appId, body.label, prefix, hash, last4, scopes, body.expires_in_days ?? null],
      );
      const keyId = res.rows[0]!.id;
      await appendAudit(tx, {
        tenantId,
        actorId: ctx.userId,
        action: 'apikey_created',
        targetType: 'api_key',
        targetId: keyId,
        metadata: { target_user_id: body.user_id, app_id: appId, label: body.label, scopes },
        debitAccount: 'apikey:nonexistent',
        creditAccount: `apikey:${keyId}:active`,
      });
      return keyId;
    });
    return { id, key: raw, label: body.label, prefix, last4, scopes, app_id: appId };
  });

  app.delete('/v1/admin/tenants/:tenantId/apikeys/:keyId', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId, keyId } = request.params as { tenantId: string; keyId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    await rls.withTenant({ tenantId, userId: ctx.userId }, async (tx) => {
      const res = await tx.query(
        `UPDATE api_keys SET status = 'revoked', revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND status = 'active' RETURNING id`,
        [keyId, tenantId],
      );
      if (!res.rows[0]) fail(404, 'NOT_FOUND', 'API key not found');
      await appendAudit(tx, {
        tenantId,
        actorId: ctx.userId,
        action: 'apikey_revoked',
        targetType: 'api_key',
        targetId: keyId,
        metadata: {},
        debitAccount: 'apikey:active',
        creditAccount: 'apikey:revoked',
      });
    });
    return { ok: true };
  });

  // ---- audit trail ----
  app.get('/v1/admin/tenants/:tenantId/audit', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId } = request.params as { tenantId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    const limit = Math.min(Number((request.query as { limit?: string }).limit ?? 100) || 100, 500);
    const rows = await rls.withTenant({ tenantId, userId: ctx.userId }, (tx) =>
      tx.queryMany(
        `SELECT id, action, user_id, target_type, target_id, metadata, prev_hash, entry_hash, created_at
         FROM audit_log WHERE tenant_id = $1 ORDER BY id DESC LIMIT $2`,
        [tenantId, limit],
      ),
    );
    return { entries: rows };
  });

  app.get('/v1/admin/tenants/:tenantId/ledger', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { tenantId } = request.params as { tenantId: string };
    await requireTenantRole(pool, ctx, tenantId, ['owner', 'admin']);
    const rows = await rls.withTenant({ tenantId, userId: ctx.userId }, (tx) =>
      tx.queryMany(
        `SELECT tx_id, leg, account, delta, action, ref_type, ref_id, created_at
         FROM identity_ledger WHERE tenant_id = $1 ORDER BY id DESC LIMIT 200`,
        [tenantId],
      ),
    );
    const balance = await rls.withTenant({ tenantId, userId: ctx.userId }, (tx) =>
      tx.queryOne<{ total: string }>(`SELECT COALESCE(SUM(delta), 0)::text AS total FROM identity_ledger WHERE tenant_id = $1`, [tenantId]),
    );
    return { entries: rows, balance: Number(balance?.total ?? 0) };
  });

  // ---- signing key rotation ----
  app.post('/v1/admin/keys/rotate', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    if (!ctx.platformAdmin) fail(403, 'FORBIDDEN', 'Platform administrator required');
    const previousKid = getKey().kid;
    const rotated = await rotateSigningKey(pool, config.keyRotationDays);
    setKey(rotated);
    await retireOldKeys(pool);
    await appendAudit(pool, {
      tenantId: ctx.tenantId,
      actorId: ctx.userId,
      action: 'key_rotated',
      targetType: 'jwks_key',
      metadata: { previous_kid: previousKid, new_kid: rotated.kid },
      debitAccount: `jwks:key:${previousKid}:active`,
      creditAccount: `jwks:key:${rotated.kid}:active`,
    });
    return { kid: rotated.kid, previous_kid: previousKid, created_at: rotated.createdAt.toISOString(), expires_at: rotated.expiresAt.toISOString() };
  });

  app.get('/v1/admin/keys', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    if (!ctx.platformAdmin) fail(403, 'FORBIDDEN', 'Platform administrator required');
    const res = await pool.query(
      `SELECT kid, status, created_at, expires_at, retired_at FROM jwks_keys ORDER BY id DESC`,
    );
    return { keys: res.rows };
  });
}

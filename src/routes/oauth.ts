import type { FastifyInstance, FastifyReply } from 'fastify';
import { Type } from 'typebox';
import { randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.ts';
import type { RLSClient } from '@allah/rls';
import type { AppConfig } from '../config.ts';
import type { KeyMaterial, TokenClaims } from '../auth.ts';
import {
  authenticate,
  buildJwks,
  isTenantAdmin,
  newClientCredentials,
  newOpaqueToken,
  requireTenantRole,
  sha256Hex,
  signJwt,
  verifyAccessToken,
  verifyPkce,
  safeEqualHex,
} from '../auth.ts';
import { appendAudit } from '../audit.ts';
import { fail } from '../errors.ts';

const EMAIL_PATTERN = '^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$';

const LoginBody = Type.Object({
  email: Type.String({ pattern: EMAIL_PATTERN, minLength: 3, maxLength: 254 }),
  password: Type.String({ minLength: 1 }),
  tenant_slug: Type.Optional(Type.String()),
});

const RegisterBody = Type.Object({
  email: Type.String({ pattern: EMAIL_PATTERN, minLength: 3, maxLength: 254 }),
  password: Type.String({ minLength: 12 }),
  name: Type.Optional(Type.String()),
  tenant_slug: Type.String({ pattern: '^[a-z0-9-]{3,64}$' }),
  tenant_name: Type.String({ minLength: 1, maxLength: 128 }),
});

const AuthorizeQuery = Type.Object({
  response_type: Type.Literal('code'),
  client_id: Type.String(),
  redirect_uri: Type.String(),
  scope: Type.Optional(Type.String()),
  state: Type.Optional(Type.String()),
  code_challenge: Type.String(),
  code_challenge_method: Type.Optional(Type.Union([Type.Literal('S256'), Type.Literal('plain')])),
  nonce: Type.Optional(Type.String()),
});

const TokenBody = Type.Object({
  grant_type: Type.Union([
    Type.Literal('authorization_code'),
    Type.Literal('refresh_token'),
    Type.Literal('client_credentials'),
  ]),
  code: Type.Optional(Type.String()),
  redirect_uri: Type.Optional(Type.String()),
  code_verifier: Type.Optional(Type.String()),
  refresh_token: Type.Optional(Type.String()),
  client_id: Type.Optional(Type.String()),
  client_secret: Type.Optional(Type.String()),
  scope: Type.Optional(Type.String()),
});

const IntrospectBody = Type.Object({
  token: Type.String(),
  token_type_hint: Type.Optional(Type.String()),
});

const RevokeBody = Type.Object({
  token: Type.String(),
  token_type_hint: Type.Optional(Type.String()),
});

const ClientCreateBody = Type.Object({
  name: Type.String({ minLength: 1 }),
  // client_credentials clients have no browser redirect.
  redirect_uris: Type.Array(Type.String()),
  scopes: Type.Optional(Type.Array(Type.String())),
  grant_types: Type.Optional(Type.Array(Type.String())),
  token_endpoint_auth_method: Type.Optional(Type.String()),
});

interface OAuthDeps {
  pool: DbPool;
  rls: RLSClient;
  config: AppConfig;
  getKey: () => KeyMaterial;
}

interface LoginRow {
  user_id: string;
  email: string;
  name: string | null;
  locale: string;
  password_hash: string;
  is_platform_admin: boolean;
  tenant_id: string;
  tenant_slug: string;
  role: string;
}

async function verifyLogin(pool: DbPool, body: { email: string; password: string; tenant_slug?: string }): Promise<LoginRow> {
  const res = await pool.query<LoginRow>(`SELECT * FROM fn_lookup_user_for_login($1, $2)`, [
    body.email,
    body.tenant_slug ?? null,
  ]);
  const row = res.rows[0];
  if (!row || row.password_hash === 'INVITE_PENDING') {
    fail(401, 'INVALID_CREDENTIALS', 'Invalid email or password');
  }
  const ok = await Bun.password.verify(body.password, row.password_hash).catch(() => false);
  if (!ok) fail(401, 'INVALID_CREDENTIALS', 'Invalid email or password');
  return row;
}

function issueSessionToken(row: LoginRow, deps: OAuthDeps): Promise<string> {
  const scopes = row.role === 'owner' || row.role === 'admin' ? 'admin tenant' : 'tenant';
  return signJwt(
    {
      sub: row.user_id,
      tid: row.tenant_id,
      role: row.role,
      email: row.email,
      padmin: row.is_platform_admin,
      scope: scopes,
      typ: 'session',
    },
    deps.getKey(),
    deps.config.issuer,
    deps.config.audience,
    deps.config.accessTokenTtl,
  );
}

function clientCredentials(request: { headers: Record<string, unknown>; body: Record<string, unknown> | undefined }) {
  const header = request.headers.authorization;
  if (typeof header === 'string' && header.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx >= 0) return { clientId: decoded.slice(0, idx), clientSecret: decoded.slice(idx + 1) };
  }
  const body = request.body ?? {};
  return {
    clientId: typeof body.client_id === 'string' ? body.client_id : undefined,
    clientSecret: typeof body.client_secret === 'string' ? body.client_secret : undefined,
  };
}

async function requireClient(pool: DbPool, creds: { clientId?: string; clientSecret?: string }) {
  if (!creds.clientId) fail(401, 'INVALID_CLIENT', 'Client authentication required');
  const res = await pool.query<{
    id: string;
    tenant_id: string;
    client_id: string;
    client_secret_hash: string;
    scopes: string[];
    grant_types: string[];
    token_endpoint_auth_method: string;
    redirect_uris: string[];
  }>(`SELECT * FROM fn_lookup_oauth_client($1)`, [creds.clientId]);
  const client = res.rows[0];
  if (!client) fail(401, 'INVALID_CLIENT', 'Unknown client');
  if (client.token_endpoint_auth_method !== 'none') {
    if (!creds.clientSecret || !safeEqualHex(sha256Hex(creds.clientSecret), client.client_secret_hash)) {
      fail(401, 'INVALID_CLIENT', 'Invalid client secret');
    }
  }
  return client;
}

function redirectUriWith(reply: FastifyReply, uri: string, params: Record<string, string | undefined>) {
  const url = new URL(uri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) url.searchParams.set(key, value);
  }
  return reply.redirect(url.toString());
}

export function registerOAuthRoutes(app: FastifyInstance, deps: OAuthDeps): void {
  const { pool, rls, config, getKey } = deps;

  app.get('/.well-known/openid-configuration', async () => ({
    issuer: config.issuer,
    authorization_endpoint: `${config.issuer}/oauth2/authorize`,
    token_endpoint: `${config.issuer}/oauth2/token`,
    userinfo_endpoint: `${config.issuer}/oauth2/userinfo`,
    jwks_uri: `${config.issuer}/oauth2/jwks`,
    introspection_endpoint: `${config.issuer}/oauth2/introspect`,
    revocation_endpoint: `${config.issuer}/oauth2/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
    code_challenge_methods_supported: ['S256', 'plain'],
    scopes_supported: ['openid', 'profile', 'email', 'tenant', 'admin'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
  }));

  // ---- session / login ----
  app.post('/v1/auth/login', { schema: { body: LoginBody } }, async (request) => {
    const body = request.body as { email: string; password: string; tenant_slug?: string };
    const row = await verifyLogin(pool, body);
    const token = await issueSessionToken(row, deps);
    return {
      access_token: token,
      token_type: 'Bearer',
      expires_in: config.accessTokenTtl,
      user: { id: row.user_id, email: row.email, name: row.name },
      tenant: { id: row.tenant_id, slug: row.tenant_slug, role: row.role },
    };
  });

  app.post('/v1/auth/register', { schema: { body: RegisterBody } }, async (request) => {
    const body = request.body as { email: string; password: string; name?: string; tenant_slug: string; tenant_name: string };
    const hash = await Bun.password.hash(body.password, { algorithm: 'argon2id' });
    let rows;
    try {
      rows = await pool.query<{ user_id: string; tenant_id: string; tenant_slug: string }>(
        `SELECT * FROM fn_register_user($1, $2, $3, $4, $5)`,
        [body.email, hash, body.name ?? null, body.tenant_slug, body.tenant_name],
      );
    } catch (error) {
      const message = (error as Error).message ?? '';
      if (message.includes('EMAIL_EXISTS')) fail(409, 'EMAIL_EXISTS', 'Email already registered');
      if (message.includes('TENANT_SLUG_EXISTS')) fail(409, 'TENANT_SLUG_EXISTS', 'Tenant slug already taken');
      throw error;
    }
    const created = rows.rows[0]!;
    const token = await signJwt(
      {
        sub: created.user_id,
        tid: created.tenant_id,
        role: 'owner',
        email: body.email.toLowerCase(),
        scope: 'admin tenant',
        typ: 'session',
      },
      getKey(),
      config.issuer,
      config.audience,
      config.accessTokenTtl,
    );
    return {
      access_token: token,
      token_type: 'Bearer',
      expires_in: config.accessTokenTtl,
      tenant: { id: created.tenant_id, slug: created.tenant_slug, role: 'owner' },
    };
  });

  // ---- authorize (PKCE) ----
  app.get('/oauth2/authorize', { schema: { querystring: AuthorizeQuery } }, async (request, reply) => {
    const q = request.query as Record<string, string>;
    const clientRes = await pool.query<{ client_id: string; redirect_uris: string[]; tenant_id: string }>(
      `SELECT client_id, redirect_uris, tenant_id FROM fn_lookup_oauth_client($1)`,
      [q.client_id],
    );
    const client = clientRes.rows[0];
    if (!client) fail(400, 'INVALID_CLIENT', 'Unknown OAuth client');
    if (!client.redirect_uris.includes(q.redirect_uri)) fail(400, 'INVALID_REDIRECT_URI', 'redirect_uri is not registered');
    if (!q.code_challenge) fail(400, 'INVALID_REQUEST', 'PKCE code_challenge is required');

    const hidden = Object.entries(q)
      .filter(([k]) => k !== 'email' && k !== 'password')
      .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(String(v))}">`)
      .join('');
    reply.type('text/html; charset=utf-8');
    return `<!doctype html><html><head><meta charset="utf-8"><title>masuk · mw-identity</title>
<style>body{font-family:system-ui;max-width:360px;margin:80px auto;padding:0 16px}label{display:block;margin:12px 0 4px}input{width:100%;padding:8px}button{margin-top:16px;padding:10px 16px}</style>
</head><body><h2>mw-identity</h2><p>Aplikasi <strong>${escapeHtml(q.client_id)}</strong> meminta akses.</p>
<form method="post" action="/oauth2/authorize">${hidden}
<label>Email</label><input name="email" type="email" required autocomplete="username">
<label>Password</label><input name="password" type="password" required autocomplete="current-password">
<label>Tenant</label><input name="tenant_slug" placeholder="opsional">
<button type="submit">Masuk dan izinkan</button></form></body></html>`;
  });

  app.post('/oauth2/authorize', async (request, reply) => {
    const body = (request.body ?? {}) as Record<string, string>;
    const clientRes = await pool.query<{ id: string; client_id: string; redirect_uris: string[]; tenant_id: string; scopes: string[] }>(
      `SELECT id, client_id, redirect_uris, tenant_id, scopes FROM fn_lookup_oauth_client($1)`,
      [body.client_id],
    );
    const client = clientRes.rows[0];
    if (!client) fail(400, 'INVALID_CLIENT', 'Unknown OAuth client');
    if (!client.redirect_uris.includes(body.redirect_uri)) fail(400, 'INVALID_REDIRECT_URI', 'redirect_uri is not registered');
    if (!body.code_challenge) fail(400, 'INVALID_REQUEST', 'PKCE code_challenge is required');

    let userId: string;
    let tenantId: string;
    let role: string;

    const bearer = await authenticate(pool, request, config.issuer, config.audience).catch(() => null);
    if (bearer) {
      userId = bearer.userId;
      tenantId = bearer.tenantId;
      role = bearer.role;
      const member = await pool.query<{ role: string }>(`SELECT role FROM fn_check_membership($1, $2)`, [userId, client.tenant_id]);
      if (member.rows[0] && member.rows[0].role) {
        role = member.rows[0].role;
        tenantId = client.tenant_id;
      } else {
        fail(403, 'ACCESS_DENIED', 'Not a member of the client tenant');
      }
    } else {
      if (!body.email || !body.password) fail(400, 'INVALID_REQUEST', 'Email and password required');
      const row = await verifyLogin(pool, { email: body.email, password: body.password, tenant_slug: body.tenant_slug });
      const member = await pool.query<{ role: string }>(`SELECT role FROM fn_check_membership($1, $2)`, [row.user_id, client.tenant_id]);
      if (!member.rows[0]) fail(403, 'ACCESS_DENIED', 'Not a member of the client tenant');
      userId = row.user_id;
      tenantId = client.tenant_id;
      role = member.rows[0].role;
    }

    const requested = (body.scope ?? 'openid').split(' ').filter(Boolean);
    const scopes = requested.filter((s) => client.scopes.includes(s));
    if (scopes.length === 0) scopes.push('openid');

    const code = newOpaqueToken('code_', 32);
    const codeHash = sha256Hex(code);
    const method = body.code_challenge_method === 'plain' ? 'plain' : 'S256';

    await rls.withTenant({ tenantId, userId }, async (tx) => {
      await tx.query(
        `INSERT INTO oauth_authorization_codes
         (client_id, user_id, tenant_id, code_hash, code_challenge, code_challenge_method, scopes, redirect_uri, nonce, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + interval '10 minutes')`,
        [client.id, userId, tenantId, codeHash, body.code_challenge, method, scopes, body.redirect_uri, body.nonce ?? null],
      );
      await appendAudit(tx, {
        tenantId,
        actorId: userId,
        action: 'oauth_authorize',
        targetType: 'oauth_client',
        targetId: client.id,
        metadata: { client_id: client.client_id, role, scopes },
        debitAccount: 'oauth:authorization_requests',
        creditAccount: `oauth:client:${client.client_id}:authorizations`,
      });
    });

    return redirectUriWith(reply, body.redirect_uri, {
      code,
      state: body.state,
    });
  });

  // ---- token ----
  app.post('/oauth2/token', { schema: { body: TokenBody } }, async (request) => {
    const body = request.body as Record<string, string>;
    const creds = clientCredentials({ headers: request.headers, body });
    const client = await requireClient(pool, creds);

    if (body.grant_type === 'authorization_code') {
      if (!body.code || !body.code_verifier || !body.redirect_uri) {
        fail(400, 'INVALID_REQUEST', 'code, code_verifier and redirect_uri are required');
      }
      const consumed = await pool.query<{
        id: string; user_id: string; tenant_id: string; scopes: string[]; code_challenge: string;
        code_challenge_method: 'S256' | 'plain'; redirect_uri: string;
      }>(`SELECT * FROM fn_consume_auth_code($1, $2)`, [sha256Hex(body.code), client.id]);
      const authCode = consumed.rows[0];
      if (!authCode) fail(400, 'INVALID_GRANT', 'Invalid or expired authorization code');
      if (authCode.redirect_uri !== body.redirect_uri) fail(400, 'INVALID_GRANT', 'redirect_uri mismatch');
      if (!verifyPkce(body.code_verifier, authCode.code_challenge, authCode.code_challenge_method)) {
        fail(400, 'INVALID_GRANT', 'PKCE verification failed');
      }

      const profile = await pool.query<{ email: string; name: string | null }>(
        `SELECT email, name FROM fn_lookup_user_profile($1)`,
        [authCode.user_id],
      );
      const roleRes = await pool.query<{ role: string }>(`SELECT role FROM fn_check_membership($1, $2)`, [
        authCode.user_id,
        authCode.tenant_id,
      ]);
      const scope = authCode.scopes.join(' ');
      const memberRole = roleRes.rows[0]?.role ?? 'member';

      const padminRes = await pool.query<{ is_platform_admin: boolean }>(
        `SELECT fn_lookup_user_platform_admin($1) AS is_platform_admin`,
        [authCode.user_id],
      );
      const padmin = padminRes.rows[0]?.is_platform_admin ?? false;
      const accessToken = await signJwt(
        {
          sub: authCode.user_id,
          tid: authCode.tenant_id,
          role: memberRole,
          email: profile.rows[0]?.email,
          scope,
          typ: 'access',
          client_id: client.client_id,
          padmin,
        },
        getKey(),
        config.issuer,
        config.audience,
        config.accessTokenTtl,
      );
      const idToken = await signJwt(
        {
          sub: authCode.user_id,
          tid: authCode.tenant_id,
          email: profile.rows[0]?.email,
          name: profile.rows[0]?.name ?? undefined,
          scope,
          typ: 'id',
        },
        getKey(),
        config.issuer,
        client.client_id,
        config.accessTokenTtl,
      );
      const refreshToken = newOpaqueToken('rt_', 32);

      await rls.withTenant({ tenantId: authCode.tenant_id, userId: authCode.user_id }, async (tx) => {
        await tx.query(
          `INSERT INTO oauth_tokens
           (client_id, user_id, tenant_id, access_token_hash, refresh_token_hash, scopes, access_expires_at, refresh_expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, now() + ($7 || ' seconds')::interval, now() + ($8 || ' seconds')::interval)`,
          [
            client.id,
            authCode.user_id,
            authCode.tenant_id,
            sha256Hex(accessToken),
            sha256Hex(refreshToken),
            authCode.scopes,
            config.accessTokenTtl,
            config.refreshTokenTtl,
          ],
        );
        await appendAudit(tx, {
          tenantId: authCode.tenant_id,
          actorId: authCode.user_id,
          action: 'oauth_token_issued',
          targetType: 'oauth_client',
          targetId: client.id,
          metadata: { client_id: client.client_id, scopes: authCode.scopes, grant: 'authorization_code' },
          debitAccount: 'oauth:issued_tokens',
          creditAccount: `oauth:client:${client.client_id}:tokens`,
        });
      });

      return {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: config.accessTokenTtl,
        refresh_token: refreshToken,
        id_token: idToken,
        scope,
      };
    }

    if (body.grant_type === 'refresh_token') {
      if (!body.refresh_token) fail(400, 'INVALID_REQUEST', 'refresh_token is required');
      const rotated = await pool.query<{ id: string; user_id: string; tenant_id: string; scopes: string[] }>(
        `SELECT * FROM fn_rotate_refresh_token($1, $2)`,
        [sha256Hex(body.refresh_token), client.id],
      );
      const old = rotated.rows[0];
      if (!old) fail(400, 'INVALID_GRANT', 'Invalid or expired refresh token');

      const profile = await pool.query<{ email: string }>(`SELECT email FROM fn_lookup_user_profile($1)`, [old.user_id]);
      const roleRes = await pool.query<{ role: string }>(`SELECT role FROM fn_check_membership($1, $2)`, [old.user_id, old.tenant_id]);
      const scope = old.scopes.join(' ');
      const padminRes = await pool.query<{ is_platform_admin: boolean }>(
        `SELECT fn_lookup_user_platform_admin($1) AS is_platform_admin`,
        [old.user_id],
      );
      const padmin = padminRes.rows[0]?.is_platform_admin ?? false;
      const accessToken = await signJwt(
        {
          sub: old.user_id,
          tid: old.tenant_id,
          role: roleRes.rows[0]?.role ?? 'member',
          email: profile.rows[0]?.email,
          scope,
          typ: 'access',
          client_id: client.client_id,
          padmin,
        },
        getKey(),
        config.issuer,
        config.audience,
        config.accessTokenTtl,
      );
      const refreshToken = newOpaqueToken('rt_', 32);

      await rls.withTenant({ tenantId: old.tenant_id, userId: old.user_id }, async (tx) => {
        await tx.query(
          `INSERT INTO oauth_tokens
           (client_id, user_id, tenant_id, access_token_hash, refresh_token_hash, scopes, access_expires_at, refresh_expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, now() + ($7 || ' seconds')::interval, now() + ($8 || ' seconds')::interval)`,
          [
            client.id,
            old.user_id,
            old.tenant_id,
            sha256Hex(accessToken),
            sha256Hex(refreshToken),
            old.scopes,
            config.accessTokenTtl,
            config.refreshTokenTtl,
          ],
        );
        await appendAudit(tx, {
          tenantId: old.tenant_id,
          actorId: old.user_id,
          action: 'oauth_token_refreshed',
          targetType: 'oauth_client',
          targetId: client.id,
          metadata: { client_id: client.client_id, scopes: old.scopes },
          debitAccount: 'oauth:rotated_refresh_tokens',
          creditAccount: `oauth:client:${client.client_id}:tokens`,
        });
      });

      return {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: config.accessTokenTtl,
        refresh_token: refreshToken,
        scope,
      };
    }

    if (body.grant_type === 'client_credentials') {
      if (!client.grant_types.includes('client_credentials')) {
        fail(400, 'UNAUTHORIZED_CLIENT', 'Client is not allowed the client_credentials grant');
      }
      const requested = (body.scope ?? client.scopes.join(' ')).split(' ').filter(Boolean);
      const scopes = requested.filter((s) => client.scopes.includes(s));
      const accessToken = await signJwt(
        {
          sub: client.id,
          tid: client.tenant_id,
          role: 'service',
          scope: scopes.join(' '),
          typ: 'access',
          client_id: client.client_id,
          m2m: true,
        },
        getKey(),
        config.issuer,
        config.audience,
        config.accessTokenTtl,
      );
      return {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: config.accessTokenTtl,
        scope: scopes.join(' '),
      };
    }

    fail(400, 'UNSUPPORTED_GRANT_TYPE', 'Unsupported grant_type');
  });

  // ---- introspect (RFC 7662; also accepts mw-identity API keys) ----
  app.post('/oauth2/introspect', { schema: { body: IntrospectBody } }, async (request) => {
    const body = request.body as { token: string };
    if (body.token.startsWith('mwi_')) {
      const res = await pool.query<{
        key_id: string; tenant_id: string; tenant_slug: string; user_id: string; app_id: string;
        scopes: string[]; expires_at: string | null;
      }>(`SELECT * FROM fn_introspect_api_key($1)`, [sha256Hex(body.token)]);
      const key = res.rows[0];
      if (!key) return { active: false };
      return {
        active: true,
        token_type: 'api_key',
        sub: key.user_id,
        tenant_id: key.tenant_id,
        tenant_slug: key.tenant_slug,
        app_id: key.app_id,
        scope: key.scopes.join(' '),
        exp: key.expires_at ? Math.floor(new Date(key.expires_at).getTime() / 1000) : undefined,
      };
    }

    try {
      const claims = await verifyAccessToken(pool, body.token, config.issuer, config.audience);
      const revoked = await pool.query<{ fn_is_token_revoked: boolean }>(`SELECT fn_is_token_revoked($1)`, [
        sha256Hex(body.token),
      ]);
      if (revoked.rows[0]?.fn_is_token_revoked) return { active: false };
      return {
        active: true,
        token_type: 'Bearer',
        sub: claims.sub,
        tenant_id: claims.tid,
        client_id: claims.client_id,
        scope: claims.scope,
        exp: claims.exp,
        iat: claims.iat,
        iss: claims.iss,
        aud: claims.aud,
      };
    } catch {
      return { active: false };
    }
  });

  // ---- userinfo ----
  app.get('/oauth2/userinfo', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const profile = await pool.query<{ id: string; email: string; email_verified: boolean; name: string | null; locale: string }>(
      `SELECT * FROM fn_lookup_user_profile($1)`,
      [ctx.userId],
    );
    const user = profile.rows[0];
    if (!user) fail(404, 'USER_NOT_FOUND', 'User not found');
    return {
      sub: user.id,
      email: user.email,
      email_verified: user.email_verified,
      name: user.name,
      locale: user.locale,
      tenant_id: ctx.tenantId,
      role: ctx.role,
      scope: ctx.scopes.join(' '),
    };
  });

  // ---- revoke ----
  app.post('/oauth2/revoke', { schema: { body: RevokeBody } }, async (request) => {
    const body = request.body as { token: string };
    if (body.token.startsWith('mwi_')) {
      const lookup = await pool.query<{ tenant_id: string; user_id: string }>(`SELECT * FROM fn_introspect_api_key($1)`, [
        sha256Hex(body.token),
      ]);
      const key = lookup.rows[0];
      if (key) {
        await rls.withTenant({ tenantId: key.tenant_id, userId: key.user_id }, async (tx) => {
          await tx.query(`UPDATE api_keys SET status = 'revoked', revoked_at = now() WHERE key_hash = $1`, [sha256Hex(body.token)]);
          await appendAudit(tx, {
            tenantId: key.tenant_id,
            actorId: key.user_id,
            action: 'apikey_revoked',
            targetType: 'api_key',
            metadata: { via: 'oauth2/revoke' },
            debitAccount: 'apikey:active',
            creditAccount: 'apikey:revoked',
          });
        });
      }
      return { ok: true };
    }

    const creds = clientCredentials({ headers: request.headers, body: request.body as Record<string, string> });
    const client = await requireClient(pool, creds);
    await pool.query(`SELECT fn_revoke_oauth_token($1, $2)`, [sha256Hex(body.token), client.id]);
    return { ok: true };
  });

  // ---- OAuth client administration (tenant-scoped) ----
  app.post('/v1/admin/clients', { schema: { body: ClientCreateBody } }, async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    if (!isTenantAdmin(ctx, ctx.tenantId)) await requireTenantRole(pool, ctx, ctx.tenantId, ['owner', 'admin']);
    const body = request.body as {
      name: string; redirect_uris: string[]; scopes?: string[]; grant_types?: string[]; token_endpoint_auth_method?: string;
    };
    const { clientId, clientSecret, secretHash } = newClientCredentials();

    const created = await rls.withTenant({ tenantId: ctx.tenantId, userId: ctx.userId }, async (tx) => {
      const res = await tx.query<{ id: string }>(
        `INSERT INTO oauth_clients
         (tenant_id, client_id, client_secret_hash, name, redirect_uris, scopes, grant_types, token_endpoint_auth_method)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
        [
          ctx.tenantId,
          clientId,
          secretHash,
          body.name,
          body.redirect_uris,
          body.scopes ?? ['openid', 'profile', 'email', 'tenant'],
          body.grant_types ?? ['authorization_code', 'refresh_token'],
          body.token_endpoint_auth_method ?? 'client_secret_post',
        ],
      );
      const id = res.rows[0]!.id;
      await appendAudit(tx, {
        tenantId: ctx.tenantId,
        actorId: ctx.userId,
        action: 'oauth_client_created',
        targetType: 'oauth_client',
        targetId: id,
        metadata: { client_id: clientId, name: body.name, redirect_uris: body.redirect_uris },
        debitAccount: 'oauth:unregistered_clients',
        creditAccount: `oauth:client:${clientId}:registered`,
      });
      return id;
    });

    return { id: created, client_id: clientId, client_secret: clientSecret };
  });

  app.get('/v1/admin/clients', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const clients = await rls.withTenant({ tenantId: ctx.tenantId, userId: ctx.userId }, (tx) =>
      tx.queryMany(
        `SELECT id, client_id, name, redirect_uris, scopes, grant_types, token_endpoint_auth_method, status, created_at
         FROM oauth_clients WHERE tenant_id = $1 ORDER BY created_at DESC`,
        [ctx.tenantId],
      ),
    );
    return { clients };
  });

  app.delete('/v1/admin/clients/:id', async (request) => {
    const ctx = await authenticate(pool, request, config.issuer, config.audience);
    const { id } = request.params as { id: string };
    await requireTenantRole(pool, ctx, ctx.tenantId, ['owner', 'admin']);
    await rls.withTenant({ tenantId: ctx.tenantId, userId: ctx.userId }, async (tx) => {
      await tx.query(`UPDATE oauth_clients SET status = 'deleted' WHERE id = $1 AND tenant_id = $2`, [id, ctx.tenantId]);
      await appendAudit(tx, {
        tenantId: ctx.tenantId,
        actorId: ctx.userId,
        action: 'oauth_client_deleted',
        targetType: 'oauth_client',
        targetId: id,
        metadata: {},
        debitAccount: 'oauth:active_clients',
        creditAccount: 'oauth:deleted_clients',
      });
    });
    return { ok: true };
  });

  // ---- JWKS alias ----
  app.get('/.well-known/jwks.json', async () => buildJwks(pool));
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

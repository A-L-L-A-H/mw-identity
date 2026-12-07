import { afterAll, describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { PGlite } from '@electric-sql/pglite';
import { buildApp } from '../src/server.ts';
import { loadConfig } from '../src/config.ts';
import { PGlitePool } from './pglite-pool.ts';

const BOOTSTRAP_TOKEN = 'test-bootstrap-token-0123456789';
const ISSUER = 'http://identity.test';
const AUDIENCE = 'mw-identity-test';

async function harness() {
  const pool = new PGlitePool(new PGlite());
  const schema = await Bun.file(new URL('../src/db/schema.sql', import.meta.url)).text();
  await pool.exec(schema);

  const config = loadConfig({
    NODE_ENV: 'test',
    DATABASE_URL: 'postgres://unused',
    ISSUER,
    AUDIENCE,
    BOOTSTRAP_ADMIN_TOKEN: BOOTSTRAP_TOKEN,
    ACCESS_TOKEN_TTL: '900',
    REFRESH_TOKEN_TTL: '2592000',
    KEY_ROTATION_DAYS: '30',
  } as NodeJS.ProcessEnv);

  const built = await buildApp({ config, pool, skipMigrations: true });
  await built.app.ready();

  const bootstrap = async (email = 'owner@example.com', slug = 'acme') => {
    const res = await built.app.inject({
      method: 'POST',
      url: '/v1/bootstrap',
      headers: { 'x-bootstrap-token': BOOTSTRAP_TOKEN },
      payload: { email, password: 'correct-horse-battery', tenant_slug: slug, tenant_name: 'Acme' },
    });
    expect(res.statusCode).toBe(200);
    return res.json() as { access_token: string; tenant_id: string; user_id: string };
  };

  const auth = (token: string) => ({ authorization: `Bearer ${token}` });

  const close = async () => {
    await built.close();
  };

  return { ...built, pool, bootstrap, auth, close };
}

const schemaHash = (value: string) => createHash('sha256').update(value).digest('hex');

describe('schema and RLS', () => {
  test('migration is idempotent and RLS isolates tenants', async () => {
    const h = await harness();
    const schema = await Bun.file(new URL('../src/db/schema.sql', import.meta.url)).text();
    await h.pool.exec(schema); // second run must not fail

    const t1 = '11111111-1111-4111-8111-111111111111';
    const t2 = '22222222-2222-4222-8222-222222222222';
    await h.pool.exec(`
      INSERT INTO tenants (id, slug, name) VALUES ('${t1}', 't1', 'Tenant 1'), ('${t2}', 't2', 'Tenant 2');
      INSERT INTO users (id, email, password_hash) VALUES ('33333333-3333-4333-8333-333333333333', 'a@example.com', 'x');
      INSERT INTO memberships (user_id, tenant_id, role) VALUES ('33333333-3333-4333-8333-333333333333', '${t1}', 'owner');
      INSERT INTO api_keys (tenant_id, user_id, app_id, label, prefix, key_hash, last4, scopes)
        VALUES ('${t1}', '33333333-3333-4333-8333-333333333333', 'app', 't1-key', 'p', 'h1', '0001', '{}'),
               ('${t2}', '33333333-3333-4333-8333-333333333333', 'app', 't2-key', 'p', 'h2', '0002', '{}');
    `);

    const isolated = await h.pool.connect();
    try {
      await isolated.query('BEGIN');
      await isolated.query('SET LOCAL ROLE mw_identity_app');
      await isolated.query(`SELECT set_config('app.tenant_id', $1, true)`, [t1]);
      const visible = await isolated.query<{ count: string }>('SELECT count(*)::text AS count FROM api_keys');
      expect(visible.rows[0]!.count).toBe('1');
      const labels = await isolated.query<{ label: string }>('SELECT label FROM api_keys');
      expect(labels.rows.map((r) => r.label)).toEqual(['t1-key']);
    } finally {
      await isolated.query('ROLLBACK');
      isolated.release();
    }

    await h.close();
  }, 60_000);

  test('audit log is append-only and hash-chained; ledger balances per transaction', async () => {
    const h = await harness();
    const boot = await h.bootstrap();

    await expect(h.pool.query('UPDATE audit_log SET action = $1', ['tampered'])).rejects.toThrow(/append-only/);
    await expect(h.pool.query('DELETE FROM audit_log')).rejects.toThrow(/append-only/);
    await expect(h.pool.query('UPDATE identity_ledger SET delta = 0')).rejects.toThrow(/append-only/);

    const entries = await h.pool.query<{ prev_hash: string; entry_hash: string; action: string }>(
      'SELECT prev_hash, entry_hash, action FROM audit_log ORDER BY id ASC',
    );
    expect(entries.rows.length).toBeGreaterThan(0);
    let previous = '0'.repeat(64);
    for (const entry of entries.rows) {
      expect(entry.prev_hash).toBe(previous);
      previous = entry.entry_hash;
    }

    const unbalanced = await h.pool.query<{ tx_id: string }>(
      'SELECT tx_id FROM identity_ledger GROUP BY tx_id HAVING SUM(delta) <> 0',
    );
    expect(unbalanced.rows).toHaveLength(0);

    const auditCount = Number((await h.pool.query<{ n: string }>('SELECT count(*)::text AS n FROM audit_log')).rows[0]!.n);
    const ledgerPairs = Number((await h.pool.query<{ n: string }>('SELECT count(*)::text AS n FROM identity_ledger')).rows[0]!.n);
    expect(ledgerPairs).toBe(auditCount * 2);
    expect(boot.tenant_id).toBeTruthy();

    await h.close();
  }, 60_000);
});

describe('production role (RLS enforced)', () => {
  test('platform-admin tenant listing works for mw_identity_app, while direct reads stay isolated', async () => {
    const pool = new PGlitePool(new PGlite());
    const schema = await Bun.file(new URL('../src/db/schema.sql', import.meta.url)).text();
    await pool.exec(schema);
    // Simulate the production connection role, which is subject to RLS.
    await pool.exec('SET ROLE mw_identity_app');

    const config = loadConfig({
      NODE_ENV: 'test',
      DATABASE_URL: 'postgres://unused',
      ISSUER,
      AUDIENCE,
      BOOTSTRAP_ADMIN_TOKEN: BOOTSTRAP_TOKEN,
      ACCESS_TOKEN_TTL: '900',
      REFRESH_TOKEN_TTL: '2592000',
      KEY_ROTATION_DAYS: '30',
    } as NodeJS.ProcessEnv);
    const built = await buildApp({ config, pool, skipMigrations: true });
    await built.app.ready();

    const boot = await built.app.inject({
      method: 'POST',
      url: '/v1/bootstrap',
      headers: { 'x-bootstrap-token': BOOTSTRAP_TOKEN },
      payload: { email: 'owner@example.com', password: 'correct-horse-battery', tenant_slug: 'acme', tenant_name: 'Acme' },
    });
    expect(boot.statusCode).toBe(200);

    const list = await built.app.inject({
      method: 'GET',
      url: '/v1/admin/tenants',
      headers: { authorization: `Bearer ${boot.json().access_token}` },
    });
    expect(list.statusCode).toBe(200);
    expect(list.json().tenants).toHaveLength(1);
    expect(list.json().tenants[0].slug).toBe('acme');

    // Without app.tenant_id the RLS policy hides every tenant row.
    const direct = await pool.query<{ n: number }>('SELECT count(*)::int AS n FROM tenants');
    expect(direct.rows[0]!.n).toBe(0);

    await built.close();
  }, 60_000);
});

describe('JWKS and bootstrap', () => {
  test('JWKS exposes only the RS256 public key', async () => {
    const h = await harness();
    const res = await h.app.inject({ method: 'GET', url: '/oauth2/jwks' });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { keys: Array<Record<string, unknown>> };
    expect(body.keys).toHaveLength(1);
    expect(body.keys[0]!.kty).toBe('RSA');
    expect(body.keys[0]!.alg).toBe('RS256');
    expect(body.keys[0]!.kid).toBe(h.key.kid);
    expect(body.keys[0]!.d).toBeUndefined();
    expect(body.keys[0]!.n).toBeTruthy();

    const discovery = await h.app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    expect(discovery.json().issuer).toBe(ISSUER);
    await h.close();
  }, 60_000);

  test('bootstrap is token-guarded and single-use; login issues a session token', async () => {
    const h = await harness();
    const denied = await h.app.inject({
      method: 'POST',
      url: '/v1/bootstrap',
      headers: { 'x-bootstrap-token': 'wrong-token' },
      payload: { email: 'owner@example.com', password: 'correct-horse-battery', tenant_slug: 'acme', tenant_name: 'Acme' },
    });
    expect(denied.statusCode).toBe(401);

    const boot = await h.bootstrap();
    const replay = await h.app.inject({
      method: 'POST',
      url: '/v1/bootstrap',
      headers: { 'x-bootstrap-token': BOOTSTRAP_TOKEN },
      payload: { email: 'second@example.com', password: 'correct-horse-battery', tenant_slug: 'other', tenant_name: 'Other' },
    });
    expect(replay.statusCode).toBe(409);

    const login = await h.app.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'owner@example.com', password: 'correct-horse-battery', tenant_slug: 'acme' },
    });
    expect(login.statusCode).toBe(200);
    const body = login.json() as { access_token: string; tenant: { id: string; role: string } };
    expect(body.tenant.id).toBe(boot.tenant_id);
    expect(body.tenant.role).toBe('owner');

    const badLogin = await h.app.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'owner@example.com', password: 'wrong-password', tenant_slug: 'acme' },
    });
    expect(badLogin.statusCode).toBe(401);
    await h.close();
  }, 60_000);
});

describe('scoped API keys', () => {
  test('mint, introspect, isolate by tenant, and revoke', async () => {
    const h = await harness();
    const boot = await h.bootstrap();

    const minted = await h.app.inject({
      method: 'POST',
      url: '/v1/apikeys',
      headers: h.auth(boot.access_token),
      payload: { label: 'calo-server', app_id: 'calo', scopes: ['chat', 'billing'] },
    });
    expect(minted.statusCode).toBe(200);
    const key = minted.json() as { id: string; key: string; prefix: string };
    expect(key.key.startsWith('mwi_live_')).toBe(true);

    const introspected = await h.app.inject({
      method: 'POST',
      url: '/v1/apikeys/introspect',
      payload: { token: key.key },
    });
    expect(introspected.statusCode).toBe(200);
    const info = introspected.json();
    expect(info.active).toBe(true);
    expect(info.tenant_id).toBe(boot.tenant_id);
    expect(info.app_id).toBe('calo');
    expect(info.scopes).toEqual(['chat', 'billing']);

    // Another tenant cannot see this key
    const registered = await h.app.inject({
      method: 'POST',
      url: '/v1/auth/register',
      payload: {
        email: 'other@example.com',
        password: 'another-good-password',
        tenant_slug: 'other',
        tenant_name: 'Other',
      },
    });
    expect(registered.statusCode).toBe(200);
    const otherToken = registered.json().access_token as string;
    const list = await h.app.inject({ method: 'GET', url: '/v1/apikeys', headers: h.auth(otherToken) });
    expect(list.json().keys).toHaveLength(0);

    const revoked = await h.app.inject({
      method: 'DELETE',
      url: `/v1/apikeys/${key.id}`,
      headers: h.auth(boot.access_token),
    });
    expect(revoked.statusCode).toBe(200);
    const after = await h.app.inject({
      method: 'POST',
      url: '/v1/apikeys/introspect',
      payload: { token: key.key },
    });
    expect(after.json().active).toBe(false);

    await h.close();
  }, 60_000);
});

describe('OAuth2 / OIDC with PKCE', () => {
  test('authorize rejects bad PKCE, token issues RS256 access + id tokens, userinfo works, refresh rotates, revoke stops refresh', async () => {
    const h = await harness();
    const boot = await h.bootstrap();

    const clientRes = await h.app.inject({
      method: 'POST',
      url: '/v1/admin/clients',
      headers: h.auth(boot.access_token),
      payload: {
        name: 'Calo Studio',
        redirect_uris: ['https://studio.example/callback'],
        scopes: ['openid', 'profile', 'email', 'tenant'],
        grant_types: ['authorization_code', 'refresh_token'],
        token_endpoint_auth_method: 'client_secret_post',
      },
    });
    expect(clientRes.statusCode).toBe(200);
    const client = clientRes.json() as { client_id: string; client_secret: string };

    const verifier = 'verifier-0123456789-abcdefghijklmnopqrstuvwxyz';
    const challenge = createHash('sha256').update(verifier).digest('base64url');

    const form = await h.app.inject({ method: 'GET', url: '/oauth2/authorize', query: {
      response_type: 'code',
      client_id: client.client_id,
      redirect_uri: 'https://studio.example/callback',
      scope: 'openid email tenant',
      state: 'state-1',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    } });
    expect(form.statusCode).toBe(200);
    expect(form.body).toContain('<form');

    const authorized = await h.app.inject({
      method: 'POST',
      url: '/oauth2/authorize',
      payload: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: 'https://studio.example/callback',
        scope: 'openid email tenant',
        state: 'state-1',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        email: 'owner@example.com',
        password: 'correct-horse-battery',
        tenant_slug: 'acme',
      },
    });
    expect(authorized.statusCode).toBe(302);
    const location = new URL(authorized.headers.location as string);
    const code = location.searchParams.get('code')!;
    expect(code.startsWith('code_')).toBe(true);
    expect(location.searchParams.get('state')).toBe('state-1');

    const wrongPkce = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'authorization_code',
        code,
        redirect_uri: 'https://studio.example/callback',
        code_verifier: 'wrong-verifier',
        client_id: client.client_id,
        client_secret: client.client_secret,
      },
    });
    expect(wrongPkce.statusCode).toBe(400);
    expect(wrongPkce.json().error.code).toBe('INVALID_GRANT');

    // The failed attempt consumed the code by design; obtain a fresh one.
    const authorizedAgain = await h.app.inject({
      method: 'POST',
      url: '/oauth2/authorize',
      payload: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: 'https://studio.example/callback',
        scope: 'openid email tenant',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        email: 'owner@example.com',
        password: 'correct-horse-battery',
        tenant_slug: 'acme',
      },
    });
    const code2 = new URL(authorizedAgain.headers.location as string).searchParams.get('code')!;

    const tokenRes = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'authorization_code',
        code: code2,
        redirect_uri: 'https://studio.example/callback',
        code_verifier: verifier,
        client_id: client.client_id,
        client_secret: client.client_secret,
      },
    });
    expect(tokenRes.statusCode).toBe(200);
    const tokens = tokenRes.json() as { access_token: string; id_token: string; refresh_token: string; scope: string };
    expect(tokens.access_token.split('.')).toHaveLength(3);
    expect(tokens.id_token.split('.')).toHaveLength(3);
    expect(tokens.scope).toBe('openid email tenant');

    const header = JSON.parse(Buffer.from(tokens.access_token.split('.')[0]!, 'base64url').toString());
    expect(header.alg).toBe('RS256');
    expect(header.kid).toBe(h.key.kid);

    // Token contract consumed by CALO and MoonWitness: a human session carries the
    // tenant, the membership role and the platform-admin flag, and is never marked
    // as machine-to-machine.
    const claims = JSON.parse(Buffer.from(tokens.access_token.split('.')[1]!, 'base64url').toString());
    expect(claims.tid).toBe(boot.tenant_id);
    expect(claims.role).toBe('owner');
    expect(claims.padmin).toBe(true);
    expect(claims.m2m).toBeUndefined();
    expect(claims.typ).toBe('access');

    const userinfo = await h.app.inject({
      method: 'GET',
      url: '/oauth2/userinfo',
      headers: h.auth(tokens.access_token),
    });
    expect(userinfo.statusCode).toBe(200);
    expect(userinfo.json().email).toBe('owner@example.com');
    expect(userinfo.json().tenant_id).toBe(boot.tenant_id);

    const introspection = await h.app.inject({
      method: 'POST',
      url: '/oauth2/introspect',
      payload: { token: tokens.access_token },
    });
    expect(introspection.json().active).toBe(true);
    expect(introspection.json().tenant_id).toBe(boot.tenant_id);

    const refreshed = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'refresh_token',
        refresh_token: tokens.refresh_token,
        client_id: client.client_id,
        client_secret: client.client_secret,
      },
    });
    expect(refreshed.statusCode).toBe(200);
    const nextRefresh = refreshed.json().refresh_token as string;

    const revoked = await h.app.inject({
      method: 'POST',
      url: '/oauth2/revoke',
      payload: { token: nextRefresh, client_id: client.client_id, client_secret: client.client_secret },
    });
    expect(revoked.statusCode).toBe(200);

    const reuse = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'refresh_token',
        refresh_token: nextRefresh,
        client_id: client.client_id,
        client_secret: client.client_secret,
      },
    });
    expect(reuse.statusCode).toBe(400);

    // Machine-to-machine client_credentials token must carry m2m=true, no padmin, role=service
    const m2mClient = await h.app.inject({
      method: 'POST',
      url: '/v1/admin/clients',
      headers: h.auth(boot.access_token),
      payload: {
        name: 'M2M Service',
        redirect_uris: [],
        scopes: ['admin'],
        grant_types: ['client_credentials'],
        token_endpoint_auth_method: 'client_secret_post',
      },
    });
    expect(m2mClient.statusCode).toBe(200);
    const m2m = m2mClient.json() as { client_id: string; client_secret: string };

    const m2mToken = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: m2m.client_id,
        client_secret: m2m.client_secret,
        scope: 'admin',
      },
    });
    expect(m2mToken.statusCode).toBe(200);
    const m2mAccess = m2mToken.json().access_token as string;
    const m2mClaims = JSON.parse(Buffer.from(m2mAccess.split('.')[1]!, 'base64url').toString());
    expect(m2mClaims.m2m).toBe(true);
    expect(m2mClaims.role).toBe('service');
    expect(m2mClaims.padmin).toBeUndefined();
    expect(m2mClaims.typ).toBe('access');
    expect(m2mClaims.scope).toContain('admin');

    await h.close();
  }, 90_000);
});

describe('OpenAPI contract', () => {
  test('openapi.json documents the identity endpoints', async () => {
    const h = await harness();
    const res = await h.app.inject({ method: 'GET', url: '/openapi.json' });
    expect(res.statusCode).toBe(200);
    const spec = res.json();
    expect(spec.openapi).toMatch(/^3\.1/);
    for (const path of ['/oauth2/token', '/oauth2/jwks', '/oauth2/introspect', '/oauth2/userinfo', '/v1/apikeys', '/v1/admin/tenants']) {
      expect(spec.paths[path]).toBeDefined();
    }
    await h.close();
  }, 60_000);
});

// Local schemaHash kept for future tamper-evidence checks without widening scope.
void schemaHash;
afterAll(() => undefined);

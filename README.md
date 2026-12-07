# mw-identity

Centralized multi-tenant identity, OAuth2/OIDC and scoped API-key service for the A-L-L-A-H ecosystem.

- **Stack:** Bun 1.4.5 · TypeScript · Fastify 5 · TypeBox · PostgreSQL 17
- **Consumers:** CALO (`mw-ai-gateway-stack`) is the first consumer; see [docs/CALO_INTEGRATION.md](docs/CALO_INTEGRATION.md).

## What it provides

| Area | Endpoints |
| --- | --- |
| OIDC discovery | `GET /.well-known/openid-configuration` |
| JWKS (RS256) | `GET /oauth2/jwks` |
| OAuth2 authorize (PKCE) | `GET/POST /oauth2/authorize` |
| Token | `POST /oauth2/token` (`authorization_code`, `refresh_token`, `client_credentials`) |
| Introspection | `POST /oauth2/introspect` (JWT and `mwi_` API keys) |
| UserInfo | `GET /oauth2/userinfo` |
| Revoke | `POST /oauth2/revoke` |
| Session login/register | `POST /v1/auth/login`, `POST /v1/auth/register` |
| API keys | `POST/GET /v1/apikeys`, `DELETE /v1/apikeys/:id`, `POST /v1/apikeys/introspect` |
| Admin tenants/members/clients/keys | `/v1/admin/*` |
| Bootstrap (one-shot) | `POST /v1/bootstrap` with `x-bootstrap-token` |
| Contract | `GET /openapi.json`, `GET /docs` |

## Security model

- **RS256 JWTs** signed by the active key in `jwks_keys`; the previous key stays in JWKS as `retiring` during the rotation grace period.
- **PKCE required** on the authorization-code flow (`S256` or `plain`). Codes are single-use, 10-minute TTL, stored hashed.
- **API keys** are stored only as SHA-256 hashes, scoped per tenant + app + scopes, with optional expiry and revocation.
- **Tenant isolation** is enforced by PostgreSQL RLS on `tenants`, `users`, `memberships`, `api_keys`, OAuth tables, `audit_log` and `identity_ledger`. The app connects as the non-owner `mw_identity_app` role; migrations run as the owner role.
- **Cross-tenant auth lookups** (login, OAuth client lookup, API-key introspection) go through narrow `SECURITY DEFINER` functions, never by disabling RLS.
- **Double-entry audit ledger:** every state change writes an append-only `audit_log` row with a SHA-256 hash chain plus two balanced `identity_ledger` legs (`SUM(delta) = 0` per `tx_id`). `UPDATE`/`DELETE` on both tables is rejected by trigger.

## Local development

```bash
bun install
cp .env.example .env
docker compose -f docker-compose.local.yml up -d postgres
bun run typecheck
bun test
bun run dev
```

`bun test` runs against **PGlite** (real PostgreSQL 17 compiled to WASM), so no database container is required for tests.

Create the first admin and tenant (one-shot, only when `BOOTSTRAP_ADMIN_TOKEN` is set):

```bash
curl -s http://localhost:4300/v1/bootstrap \
  -H "content-type: application/json" \
  -H "x-bootstrap-token: $BOOTSTRAP_ADMIN_TOKEN" \
  -d '{"email":"owner@example.com","password":"correct-horse-battery","tenant_slug":"acme","tenant_name":"Acme"}'
```

The response contains an `access_token` (platform admin, owner of the new tenant).

## Environment

| Variable | Required | Notes |
| --- | --- | --- |
| `DATABASE_URL` | yes | App role connection (`mw_identity_app`). |
| `MIGRATION_DATABASE_URL` | production | Owner connection used for migrations and setting the app-role password. |
| `POSTGRES_APP_PASSWORD` | production | Applied to `mw_identity_app` at boot. |
| `ISSUER` | yes | Public issuer URL, e.g. `https://identity.e-isp.id`. |
| `AUDIENCE` | no | Defaults to `mw-identity`. |
| `ACCESS_TOKEN_TTL` | no | Seconds, default `900`. |
| `REFRESH_TOKEN_TTL` | no | Seconds, default `2592000`. |
| `KEY_ROTATION_DAYS` | no | Default `30`. |
| `CORS_ORIGINS` | no | Comma-separated origins. |
| `BOOTSTRAP_ADMIN_TOKEN` | no | Enables the one-shot bootstrap endpoint. |

Secrets live only in the deployment environment; `.env.example` contains placeholders.

## RLS helper for consumer apps

`packages/rls` (`@allah/rls`) is a workspace package other Bun/PostgreSQL services can depend on:

```ts
import { createRLSClientFromPool } from '@allah/rls';

const rls = createRLSClientFromPool(pool, { requireUuid: true });

await rls.withTenant({ tenantId, userId }, async (tx) => {
  // Runs inside a transaction with set_config('app.tenant_id', ..., true).
  return tx.queryMany('SELECT * FROM invoices WHERE tenant_id = $1', [tenantId]);
});
```

`buildRlsPolicySql(table, tenantColumn, appRole)` emits idempotent `ENABLE ROW LEVEL SECURITY` + policy DDL for consumer tables.

## Key rotation

- Automatic: `ensureSigningKey` rotates when the active key is older than `KEY_ROTATION_DAYS`.
- Manual: `POST /v1/admin/keys/rotate` (platform admin). The previous key is marked `retiring` and remains in JWKS until `retireOldKeys` prunes it after the grace period.

## Deployment (Coolify)

1. Push this repository to GitHub.
2. In Coolify: **Project → Add Resource → Docker Compose**, select `docker-compose.yml`.
3. Set `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`, `ISSUER`, `AUDIENCE`, `CORS_ORIGINS`, `BOOTSTRAP_ADMIN_TOKEN` in the environment.
4. Deploy. Health check: `GET /health`.
5. Set `BOOTSTRAP_ADMIN_TOKEN` only for the first boot, run `/v1/bootstrap`, then remove it and redeploy.

## Verification

```bash
bun run typecheck   # tsc --noEmit
bun test            # schema/RLS, audit ledger, JWKS, bootstrap, API keys, PKCE flow, OpenAPI
```

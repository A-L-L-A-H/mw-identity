# CALO as the first mw-identity consumer

This document describes how `mw-ai-gateway-stack` (CALO edge-api) consumes `mw-identity`.

## Architecture

```
CALO Studio / clients
        │  RS256 access token (Bearer)
        ▼
calo-edge-api  ──►  GET /oauth2/jwks (cached by jose)  ◄──  mw-identity
        │  verify iss/aud/alg, extract tenant claim
        ▼
users row (CALO SQLite): tenant_id + identity_subject
```

CALO keeps its existing HS256 sessions, session cookies and `calo_live_sk_...` API keys. mw-identity tokens are an **additional** credential type, not a replacement, so existing deployments keep working with `IDENTITY_JWKS_URL` empty.

## Configuration

Add to CALO's environment (already declared in `.env.example` and `docker-compose.yml`):

```env
IDENTITY_JWKS_URL=https://identity.e-isp.id/oauth2/jwks
IDENTITY_ISSUER=https://identity.e-isp.id
IDENTITY_AUDIENCE=mw-identity
IDENTITY_TENANT_CLAIM=tid
```

- Empty `IDENTITY_JWKS_URL` disables the identity path entirely.
- `IDENTITY_TENANT_CLAIM` names the claim that carries the tenant UUID. mw-identity access tokens emit `tid`, so set this to `tid` when consuming mw-identity directly. The default `tenant_id` matches issuers that use the long claim name.

## What changed in edge-api

| File | Change |
| --- | --- |
| `src/identity.ts` | `verifyIdentityToken()` verifies RS256 via remote JWKS and returns `{sub, tenantId, email, role, scope}`; `resolveIdentityUser()` maps the subject to a local user row and stores `tenant_id` + `identity_subject`. |
| `src/security.ts` | `requireUser()` tries the identity verifier first (RS256 only), then falls back to the existing HS256 session path. `SessionClaims` gains `tenant_id`. |
| `src/routes/openai.ts` | `/v1/chat/completions` accepts an identity Bearer token before falling back to CALO API-key lookup. |
| `src/routes/auth.ts` | `/api/auth/session` returns `user.tenant_id`. |
| `src/db.ts` | Additive migration: `users.tenant_id`, `users.identity_subject`, indexes. |
| `src/config.ts` | `identityJwksUrl`, `identityIssuer`, `identityAudience`, `identityTenantClaim`. |

## Token flow

1. A client authenticates against mw-identity:
   - interactive: `GET/POST /oauth2/authorize` (PKCE) → `POST /oauth2/token`
   - machine: `POST /oauth2/token` (`client_credentials`) or a scoped `mwi_live_...` API key.
2. The client calls CALO with `Authorization: Bearer <access_token>`.
3. CALO verifies the signature against mw-identity JWKS (cached), checks `iss`/`aud`.
4. CALO resolves `sub`:
   - existing `users.identity_subject` → reuse that row;
   - otherwise match by `email` → link the identity subject;
   - otherwise create a local `USER` row with a random password hash (login via mw-identity only).
5. `users.tenant_id` is written on every identity-authenticated request, so downstream quota/billing can become tenant-aware.

## Multi-tenant notes

- One mw-identity user can be a member of multiple tenants. The access token is issued for **one** tenant (the OAuth client's tenant); CALO stores the tenant current at token issuance.
- To support tenant switching, obtain a new token for the target tenant (or use a tenant-bound OAuth client).
- CALO's own register/login endpoints keep creating rows with `tenant_id = NULL` until the user is linked to an identity subject.

## Verification

```bash
cd mw-ai-gateway-stack
bun run typecheck:edge-api
bun test apps/edge-api
```

The suite includes `mw-identity consumer › accepts an RS256 token via JWKS and persists tenant_id on the users row`, which spins up a local JWKS endpoint, signs a token, and asserts:
- the session endpoint accepts it,
- `users.tenant_id` and `users.identity_subject` are persisted,
- repeat requests reuse the same local user,
- a token signed by an unknown key is rejected with 401.

## Rollout order

1. Deploy mw-identity and bootstrap the first tenant (`POST /v1/bootstrap`).
2. Create an OAuth client for CALO (`POST /v1/admin/clients`) or mint a scoped API key.
3. Set CALO's `IDENTITY_*` environment and redeploy.
4. Verify `GET /health` on both services and complete one authorization-code login.
5. Keep CALO's `JWT_SECRET` and existing API keys until all clients have migrated.

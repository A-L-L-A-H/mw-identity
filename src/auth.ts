import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { SignJWT, jwtVerify, importSPKI, importPKCS8, type JWTPayload } from 'jose';
import type { DbPool, Queryable } from './db/pool.ts';
import { fail } from './errors.ts';

export const ALGORITHM = 'RS256';

export interface TokenClaims extends JWTPayload {
  sub: string;
  tid?: string;
  role?: string;
  scope?: string;
  email?: string;
  typ?: 'access' | 'id' | 'session';
  client_id?: string;
  padmin?: boolean;
  /**
   * True for machine-to-machine credentials (client_credentials grant). Consumers
   * must not treat such a token as a human session.
   */
  m2m?: boolean;
}

export interface VerifyOptions {
  issuer: string;
  audience: string;
  jwks?: JWKSet;
}

export interface JWKSet {
  keys: JWKLike[];
}

interface JWKLike {
  kid?: string;
  kty?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  x5c?: string[];
  [key: string]: unknown;
}

export interface KeyMaterial {
  kid: string;
  privatePem: string;
  publicPem: string;
  createdAt: Date;
  expiresAt: Date;
}

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

export function safeEqualHex(a: string, b: string): boolean {
  const left = createHash('sha256').update(a).digest();
  const right = createHash('sha256').update(b).digest();
  return timingSafeEqual(left, right);
}

export function newOpaqueToken(prefix: string, bytes = 32): string {
  return `${prefix}${randomBytes(bytes).toString('base64url')}`;
}

export function newApiKey(): { raw: string; hash: string; prefix: string; last4: string } {
  const raw = newOpaqueToken('mwi_live_', 24);
  return { raw, hash: sha256Hex(raw), prefix: raw.slice(0, 14), last4: raw.slice(-4) };
}

export function newClientCredentials(): { clientId: string; clientSecret: string; secretHash: string } {
  const clientId = newOpaqueToken('cli_', 12);
  const clientSecret = newOpaqueToken('sec_', 32);
  return { clientId, clientSecret, secretHash: sha256Hex(clientSecret) };
}

export function codeChallengeS256(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

export function verifyPkce(verifier: string, challenge: string, method: 'S256' | 'plain'): boolean {
  if (method === 'plain') return safeEqualHex(verifier, challenge);
  return safeEqualHex(codeChallengeS256(verifier), challenge);
}

async function importPrivateKey(pem: string): Promise<CryptoKey> {
  return importPKCS8(pem, ALGORITHM) as unknown as Promise<CryptoKey>;
}

async function importPublicKey(pem: string): Promise<CryptoKey> {
  return importSPKI(pem, ALGORITHM) as unknown as Promise<CryptoKey>;
}

export async function signJwt(
  claims: Omit<TokenClaims, 'iat' | 'exp' | 'iss' | 'aud'> & { exp?: number },
  key: KeyMaterial,
  issuer: string,
  audience: string,
  ttlSeconds: number,
): Promise<string> {
  const privateKey = await importPrivateKey(key.privatePem);
  const { exp, jti, ...rest } = claims;
  return new SignJWT(rest)
    .setProtectedHeader({ alg: ALGORITHM, kid: key.kid })
    .setJti(typeof jti === 'string' ? jti : randomUUID())
    .setIssuedAt()
    .setIssuer(issuer)
    .setAudience(audience)
    .setExpirationTime(exp ?? Math.floor(Date.now() / 1000) + ttlSeconds)
    .sign(privateKey);
}

export async function verifyJwt(token: string, publicPem: string, issuer: string, audience: string): Promise<TokenClaims> {
  const key = await importPublicKey(publicPem);
  const { payload } = await jwtVerify(token, key, { issuer, audience, algorithms: [ALGORITHM] });
  if (!payload.sub) throw new Error('missing sub');
  return payload as TokenClaims;
}

export async function loadPublicKeyForKid(pool: Queryable, kid: string): Promise<string | null> {
  const res = await pool.query<{ public_key_pem: string }>(
    `SELECT public_key_pem FROM jwks_keys WHERE kid = $1 AND status IN ('active', 'retiring')`,
    [kid],
  );
  return res.rows[0]?.public_key_pem ?? null;
}

export async function pemToJwk(pem: string, kid: string): Promise<JWKLike> {
  const { exportJWK } = await import('jose');
  const jwk = await exportJWK(await importSPKI(pem, ALGORITHM));
  return { ...jwk, use: 'sig', alg: ALGORITHM, kid };
}

export async function buildJwks(pool: Queryable): Promise<JWKSet> {
  const res = await pool.query<{ kid: string; public_key_pem: string }>(
    `SELECT kid, public_key_pem FROM jwks_keys WHERE status IN ('active', 'retiring') ORDER BY id DESC`,
  );
  const keys = await Promise.all(res.rows.map((row) => pemToJwk(row.public_key_pem, row.kid)));
  return { keys };
}

export interface AuthContext {
  userId: string;
  tenantId: string;
  role: string;
  scopes: string[];
  email?: string;
  platformAdmin: boolean;
}

const TENANT_ADMIN_ROLES = new Set(['owner', 'admin']);

export async function authenticate(
  pool: DbPool,
  request: { headers: Record<string, unknown> },
  issuer: string,
  audience: string,
): Promise<AuthContext> {
  const token = await requireBearer(request);
  const claims = await verifyAccessToken(pool, token, issuer, audience);
  if (claims.typ && claims.typ !== 'access' && claims.typ !== 'session') {
    fail(401, 'UNAUTHORIZED', 'Token is not an access token');
  }
  if (!claims.sub || !claims.tid) {
    fail(401, 'UNAUTHORIZED', 'Token missing subject or tenant');
  }
  return {
    userId: claims.sub,
    tenantId: claims.tid,
    role: typeof claims.role === 'string' ? claims.role : 'member',
    scopes: typeof claims.scope === 'string' ? claims.scope.split(' ').filter(Boolean) : [],
    email: typeof claims.email === 'string' ? claims.email : undefined,
    platformAdmin: claims.padmin === true,
  };
}

export function isTenantAdmin(ctx: AuthContext, tenantId: string): boolean {
  return ctx.platformAdmin || (ctx.tenantId === tenantId && TENANT_ADMIN_ROLES.has(ctx.role));
}

/** Re-reads the caller's live role from the database (guards against stale role claims). */
export async function requireTenantRole(
  pool: Queryable,
  ctx: AuthContext,
  tenantId: string,
  roles: readonly string[],
): Promise<void> {
  if (ctx.platformAdmin) return;
  const res = await pool.query<{ role: string }>(`SELECT role FROM fn_check_membership($1, $2)`, [ctx.userId, tenantId]);
  const liveRole = res.rows[0]?.role;
  if (!liveRole || !roles.includes(liveRole)) {
    fail(403, 'FORBIDDEN', 'Insufficient role for this tenant');
  }
}

export async function requireBearer(request: { headers: Record<string, unknown> }): Promise<string> {
  const header = request.headers.authorization;
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) {
    fail(401, 'UNAUTHORIZED', 'Bearer token required');
  }
  return header.slice(7).trim();
}

export async function verifyAccessToken(pool: DbPool, token: string, issuer: string, audience: string): Promise<TokenClaims> {
  const payload = (() => {
    const parts = token.split('.');
    if (parts.length !== 3) fail(401, 'UNAUTHORIZED', 'Malformed bearer token');
    try {
      return JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8')) as { kid?: string; alg?: string };
    } catch {
      fail(401, 'UNAUTHORIZED', 'Malformed bearer token');
    }
  })();

  if (payload.alg !== ALGORITHM || !payload.kid) {
    fail(401, 'UNAUTHORIZED', 'Unsupported token algorithm');
  }
  const pem = await loadPublicKeyForKid(pool, payload.kid);
  if (!pem) fail(401, 'UNAUTHORIZED', 'Unknown signing key');

  try {
    return await verifyJwt(token, pem, issuer, audience);
  } catch {
    fail(401, 'UNAUTHORIZED', 'Invalid or expired token');
  }
}

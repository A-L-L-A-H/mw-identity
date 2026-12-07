import { generateKeyPairSync, randomBytes } from 'node:crypto';
import type { Queryable } from './db/pool.ts';
import type { KeyMaterial } from './auth.ts';

interface StoredKeyRow {
  kid: string;
  private_key_pem: string;
  public_key_pem: string;
  created_at: string;
  expires_at: string;
}

const KEY_SIZE = 2048;
const DAY_MS = 86_400_000;

export function generateKeyMaterial(ttlDays: number): KeyMaterial {
  const kid = `kid-${randomBytes(8).toString('hex')}`;
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: KEY_SIZE,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const createdAt = new Date();
  return {
    kid,
    privatePem: privateKey,
    publicPem: publicKey,
    createdAt,
    expiresAt: new Date(createdAt.getTime() + ttlDays * DAY_MS),
  };
}

export async function insertKey(pool: Queryable, key: KeyMaterial): Promise<void> {
  await pool.query(
    `INSERT INTO jwks_keys (kid, private_key_pem, public_key_pem, status, created_at, expires_at)
     VALUES ($1, $2, $3, 'active', $4, $5)`,
    [key.kid, key.privatePem, key.publicPem, key.createdAt, key.expiresAt],
  );
}

/** Returns the active signing key, rotating it when older than rotationDays. */
export async function ensureSigningKey(pool: Queryable, rotationDays: number): Promise<KeyMaterial> {
  const res = await pool.query<StoredKeyRow & { created_at: string }>(
    `SELECT kid, private_key_pem, public_key_pem, created_at, expires_at
     FROM jwks_keys WHERE status = 'active' ORDER BY id DESC LIMIT 1`,
  );
  const row = res.rows[0];
  if (row) {
    const created = new Date(row.created_at);
    const ageDays = (Date.now() - created.getTime()) / DAY_MS;
    if (ageDays < rotationDays) {
      return {
        kid: row.kid,
        privatePem: row.private_key_pem,
        publicPem: row.public_key_pem,
        createdAt: created,
        expiresAt: new Date(row.expires_at),
      };
    }
    return rotateSigningKey(pool, rotationDays);
  }
  const key = generateKeyMaterial(rotationDays);
  await insertKey(pool, key);
  return key;
}

/** Creates a new active key and marks the previous active key as retiring (still in JWKS). */
export async function rotateSigningKey(pool: Queryable, ttlDays: number): Promise<KeyMaterial> {
  await pool.query(`UPDATE jwks_keys SET status = 'retiring', retired_at = now() WHERE status = 'active'`);
  const key = generateKeyMaterial(ttlDays);
  await insertKey(pool, key);
  return key;
}

/** Retires keys that have been 'retiring' for longer than the grace period (default 7 days). */
export async function retireOldKeys(pool: Queryable, graceDays = 7): Promise<void> {
  await pool.query(
    `UPDATE jwks_keys SET status = 'retired' WHERE status = 'retiring' AND retired_at < now() - ($1 || ' days')::interval`,
    [graceDays],
  );
}

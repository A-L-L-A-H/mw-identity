import { Pool } from 'pg';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { DbPool } from './pool.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export function loadSchemaSql(): string {
  return readFileSync(join(__dirname, 'schema.sql'), 'utf8');
}

export async function runMigrations(pool: DbPool): Promise<void> {
  const sql = loadSchemaSql();
  const client = await pool.connect();
  try {
    await client.query(sql);
  } finally {
    client.release();
  }
}

if (import.meta.main) {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    console.error('DATABASE_URL not set');
    process.exit(1);
  }
  const pool = new Pool({ connectionString: databaseUrl, max: 5 }) as unknown as DbPool;
  try {
    console.log('Running mw-identity migrations...');
    await runMigrations(pool);
    console.log('Migrations complete.');
  } finally {
    await pool.end();
  }
}

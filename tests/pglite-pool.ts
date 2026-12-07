import { PGlite } from '@electric-sql/pglite';
import type { DbClient, DbPool, QueryResultLike } from '../src/db/pool.ts';

/**
 * DbPool adapter backed by PGlite (real PostgreSQL 17 compiled to WASM).
 * connect() is serialized with a mutex because PGlite is single-connection.
 */
export class PGlitePool implements DbPool {
  private tail: Promise<void> = Promise.resolve();

  constructor(readonly db: PGlite) {}

  query = async <R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<QueryResultLike<R>> => {
    const result = await this.db.query(text, params as unknown[] | undefined);
    return { rows: result.rows as R[], rowCount: result.affectedRows ?? result.rows.length };
  };

  exec(sql: string): Promise<unknown> {
    return this.db.exec(sql);
  }

  async connect(): Promise<DbClient> {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const previous = this.tail;
    this.tail = previous.then(() => gate);
    await previous;
    return { query: this.query, release };
  }

  async end(): Promise<void> {
    await this.db.close();
  }
}

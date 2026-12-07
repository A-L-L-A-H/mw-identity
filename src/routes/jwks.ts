import type { FastifyInstance } from 'fastify';
import type { DbPool } from '../db/pool.ts';
import { buildJwks } from '../auth.ts';

export function registerJwksRoutes(app: FastifyInstance, pool: DbPool): void {
  app.get('/oauth2/jwks', async () => buildJwks(pool));
}

import type { Queryable } from './db/pool.ts';

export interface AuditEvent {
  tenantId: string | null;
  actorId: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  metadata?: Record<string, unknown>;
  debitAccount: string;
  creditAccount: string;
  requestId?: string | null;
}

/** Appends a hash-chained audit entry plus a balanced double-entry journal pair. */
export async function appendAudit(tx: Queryable, event: AuditEvent): Promise<void> {
  await tx.query(
    `SELECT fn_append_audit_ledger($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)`,
    [
      event.tenantId,
      event.actorId,
      event.action,
      event.targetType ?? null,
      event.targetId ?? null,
      JSON.stringify(event.metadata ?? {}),
      event.debitAccount,
      event.creditAccount,
      event.requestId ?? null,
    ],
  );
}

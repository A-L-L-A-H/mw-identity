export interface QueryResultLike<R = Record<string, unknown>> {
  rows: R[];
  rowCount?: number | null;
}

export interface Queryable {
  query<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<QueryResultLike<R>>;
}

export interface DbClient extends Queryable {
  release(): void;
}

export interface DbPool extends Queryable {
  connect(): Promise<DbClient>;
  end(): Promise<void>;
}

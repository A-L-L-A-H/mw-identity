import { randomUUID } from 'node:crypto';

export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
    this.name = 'HttpError';
  }
}

export function fail(status: number, code: string, message: string, details?: unknown): never {
  throw new HttpError(status, code, message, details);
}

export interface ErrorEnvelope {
  error: { code: string; message: string; requestId: string; details?: unknown };
}

export function errorEnvelope(code: string, message: string, requestId: string = randomUUID(), details?: unknown): ErrorEnvelope {
  const error: ErrorEnvelope['error'] = { code, message, requestId };
  if (details !== undefined) error.details = details;
  return { error };
}

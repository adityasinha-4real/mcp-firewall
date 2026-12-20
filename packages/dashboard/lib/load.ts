import type Database from 'better-sqlite3';
import { AuditDbError, auditDb } from './db';

/** Run a query against the shared read-only connection; a missing database becomes a message. */
export function load<T>(
  query: (db: Database.Database) => T,
  open: () => Database.Database = auditDb,
): { ok: true; data: T } | { ok: false; error: string } {
  try {
    return { ok: true, data: query(open()) };
  } catch (err) {
    if (err instanceof AuditDbError) return { ok: false, error: err.message };
    throw err;
  }
}

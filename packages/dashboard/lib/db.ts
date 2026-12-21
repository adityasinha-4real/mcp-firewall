import { resolve } from 'node:path';
import Database from 'better-sqlite3';

/**
 * The audit database, opened read-only. The proxy is the only writer; the dashboard never
 * changes a row (`readonly` at open, and `query_only` as a second lock).
 */

/** Schema versions this dashboard can read (`PRAGMA user_version`, set by the proxy). */
export const SUPPORTED_SCHEMA = { min: 1, max: 3 } as const;

export class AuditDbError extends Error {}

/** `MCPFW_AUDIT_DB`, else `data/audit.db` at the repo root (the example policy's default). */
export function auditDbPath(
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const fromEnv = env.MCPFW_AUDIT_DB;
  return fromEnv !== undefined && fromEnv !== ''
    ? resolve(fromEnv)
    : resolve(process.cwd(), '..', '..', 'data', 'audit.db');
}

export function openAuditDb(path: string): Database.Database {
  let db: Database.Database;
  try {
    db = new Database(path, { readonly: true, fileMustExist: true });
  } catch (err) {
    throw new AuditDbError(
      `cannot open the audit database at ${path}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  db.pragma('query_only = ON');
  const version = db.pragma('user_version', { simple: true }) as number;
  if (version < SUPPORTED_SCHEMA.min || version > SUPPORTED_SCHEMA.max) {
    db.close();
    throw new AuditDbError(
      `audit database schema v${String(version)} is not supported (this dashboard reads v${String(SUPPORTED_SCHEMA.min)}–v${String(SUPPORTED_SCHEMA.max)})`,
    );
  }
  return db;
}

const cache = new Map<string, Database.Database>();

/** One shared read-only connection per path for the server process. */
export function auditDb(path: string = auditDbPath()): Database.Database {
  const open = cache.get(path);
  if (open?.open === true) return open;
  const db = openAuditDb(path);
  cache.set(path, db);
  return db;
}

import { createHash } from 'node:crypto';

/**
 * Canonical JSON (RFC 8785 style): object keys sorted by UTF-16 code units, no whitespace,
 * ECMAScript number and string serialisation. Two definitions that differ only in key order or
 * formatting get the same bytes.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value))
      throw new TypeError('canonical JSON cannot encode a non-finite number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
  }
  throw new TypeError(`canonical JSON cannot encode ${typeof value}`);
}

/**
 * The pinned digest of a tool definition: sha256 of its canonical JSON, without `_meta`
 * (protocol bookkeeping that servers may change freely). Everything the model can read is in:
 * name, title, description, inputSchema, outputSchema, annotations, icons.
 */
export function toolDigest(tool: Readonly<Record<string, unknown>>): string {
  const definition = Object.fromEntries(Object.entries(tool).filter(([k]) => k !== '_meta'));
  return createHash('sha256').update(canonicalJson(definition)).digest('hex');
}

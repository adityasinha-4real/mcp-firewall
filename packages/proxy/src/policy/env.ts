import { existsSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv, type ValidateFunction } from 'ajv';
import { Ajv2020 } from 'ajv/dist/2020.js';
import type { PolicyEnv } from './args.js';

/**
 * The real `PolicyEnv`: filesystem lookups and JSON Schema compilation, kept out of the pure
 * engine.
 */

const slash = (p: string): string => p.replaceAll('\\', '/');

/** Resolve symlinks for the deepest part of `p` that exists, keeping the rest. */
function realpathDeepest(p: string): string | undefined {
  let existing = p;
  const rest: string[] = [];
  while (!existsSync(existing)) {
    const parent = dirname(existing);
    if (parent === existing) return undefined;
    rest.unshift(existing.slice(parent.length).replace(/^[\\/]+/, ''));
    existing = parent;
  }
  try {
    const real = realpathSync.native(existing);
    return rest.length === 0 ? real : [real, ...rest].join(sep);
  } catch {
    return undefined;
  }
}

export function canonicalPaths(value: string, cwd: string, home: string): string[] {
  if (value.includes('\0')) throw new Error('contains a NUL byte');
  let p = value.trim();
  if (p.startsWith('file:')) p = fileURLToPath(p);
  if (p === '~') p = home;
  else if (p.startsWith('~/') || p.startsWith('~\\')) p = home + p.slice(1);
  const lexical = resolve(cwd, p);
  const real = realpathDeepest(lexical);
  return [...new Set([lexical, real].filter((x): x is string => x !== undefined).map(slash))];
}

const DRAFT_07 = /draft-0[4-7]/;

export class SchemaValidator {
  private readonly ajv2020 = new Ajv2020({ strict: false, allErrors: false });
  private readonly ajv07 = new Ajv({ strict: false, allErrors: false });
  private readonly cache = new Map<string, ValidateFunction | null>();

  /** `undefined` when the schema can't be compiled. */
  validate(schema: unknown, value: unknown): string | null | undefined {
    const key = JSON.stringify(schema);
    let fn = this.cache.get(key);
    if (fn === undefined) {
      try {
        const $schema = (schema as { $schema?: unknown } | null)?.$schema;
        const ajv =
          typeof $schema === 'string' && DRAFT_07.test($schema) ? this.ajv07 : this.ajv2020;
        fn = ajv.compile(schema as object);
      } catch {
        fn = null;
      }
      if (this.cache.size > 500) this.cache.clear();
      this.cache.set(key, fn);
    }
    if (fn === null) return undefined;
    if (fn(value)) return null;
    const e = fn.errors?.[0];
    return e === undefined
      ? 'invalid'
      : `${e.instancePath || '<arguments>'} ${e.message ?? 'is invalid'}`;
  }
}

function canonicalHome(): string {
  const home = homedir();
  try {
    return realpathSync.native(home);
  } catch {
    return home;
  }
}

export function systemEnv(cwd: string = process.cwd()): PolicyEnv {
  const home = canonicalHome();
  const validator = new SchemaValidator();
  return {
    canonicalPaths: (value) => canonicalPaths(value, cwd, home),
    homedir: slash(home),
    caseInsensitivePaths: process.platform === 'win32' || process.platform === 'darwin',
    validate: (schema, value) => validator.validate(schema, value),
  };
}

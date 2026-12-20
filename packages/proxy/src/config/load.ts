import { readFile } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';
import type { z } from 'zod';
import { FirewallConfigSchema, type FirewallConfig } from './schema.js';

export interface ConfigIssue {
  /** Dotted path into the config, e.g. `servers.fetch.tools.fetch.action`. Empty for the root. */
  path: string;
  message: string;
}

export class ConfigError extends Error {
  readonly source: string;
  readonly issues: readonly ConfigIssue[];

  constructor(source: string, issues: readonly ConfigIssue[]) {
    const detail = issues.map((i) => `  - ${i.path || '<root>'}: ${i.message}`).join('\n');
    super(`invalid config ${source}:\n${detail}`);
    this.name = 'ConfigError';
    this.source = source;
    this.issues = issues;
  }
}

function toIssues(error: z.ZodError): ConfigIssue[] {
  return error.issues.map((issue) => ({
    path: issue.path.map(String).join('.'),
    message: issue.message,
  }));
}

/** Parse and validate config text. `source` is only used in error messages. */
export function parseConfig(text: string, source = '<inline>'): FirewallConfig {
  let raw: unknown;
  try {
    raw = parseYaml(text, { prettyErrors: true });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new ConfigError(source, [{ path: '', message: `YAML parse error: ${message}` }]);
  }

  const result = FirewallConfigSchema.safeParse(raw);
  if (!result.success) {
    throw new ConfigError(source, toIssues(result.error));
  }
  return result.data;
}

/** Read, parse and validate a config file. */
export async function loadConfigFile(path: string): Promise<FirewallConfig> {
  const text = await readFile(path, 'utf8');
  return parseConfig(text, path);
}

/**
 * Body-derived HTTP headers of the 2026-07-28 Streamable HTTP binding (SEP-2243).
 *
 * A modern request (one whose `_meta` names a protocol version) must carry headers that mirror
 * its body, and a server rejects any disagreement with -32020:
 * - `MCP-Protocol-Version`: the version in `_meta`;
 * - `Mcp-Method`: the method;
 * - `Mcp-Name`: the name, URI or task id of the methods in `NAME_SOURCE`;
 * - `Mcp-Param-<Name>`: for `tools/call`, each argument the tool's `inputSchema` declares with
 *   `x-mcp-header`.
 * Values that aren't a plain-ASCII field value are sent as `=?base64?<utf-8 base64>?=`.
 *
 * Legacy (2025) messages get none of these. This mirrors the official TypeScript SDK client
 * (`@modelcontextprotocol/client` 2.6.0), which the compatibility test checks against.
 */

const PROTOCOL_VERSION_META = 'io.modelcontextprotocol/protocolVersion';
const B64_PREFIX = '=?base64?';
const B64_SUFFIX = '?=';

const NAME_SOURCE: Readonly<Record<string, string>> = {
  'tools/call': 'name',
  'prompts/get': 'name',
  'resources/read': 'uri',
  'tasks/get': 'taskId',
  'tasks/update': 'taskId',
  'tasks/cancel': 'taskId',
  'events/poll': 'name',
  'events/stream': 'name',
  'events/subscribe': 'name',
  'events/unsubscribe': 'name',
};

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

function needsBase64(s: string): boolean {
  if (s.length === 0) return true;
  if (s.startsWith(B64_PREFIX) && s.endsWith(B64_SUFFIX)) return true;
  if (s !== s.trim()) return true;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 9 || (c >= 32 && c <= 126)) continue;
    return true;
  }
  return false;
}

export function encodeHeaderValue(value: string): string {
  return needsBase64(value)
    ? `${B64_PREFIX}${Buffer.from(value, 'utf8').toString('base64')}${B64_SUFFIX}`
    : value;
}

/** An `x-mcp-header` declaration: where the argument is, and the header's name suffix. */
export interface HeaderParam {
  readonly path: readonly string[];
  readonly header: string;
}

const HEADER_NAME = /^[A-Za-z0-9-]{1,64}$/u;
const MAX_DEPTH = 8;

/** The `x-mcp-header` declarations of a tool's `inputSchema` (nested object properties too). */
export function headerParams(inputSchema: unknown): HeaderParam[] {
  const out: HeaderParam[] = [];
  const walk = (schema: unknown, path: string[]): void => {
    if (!isObj(schema) || path.length > MAX_DEPTH) return;
    const props = schema.properties;
    if (!isObj(props)) return;
    for (const [key, sub] of Object.entries(props)) {
      if (!isObj(sub)) continue;
      const h = sub['x-mcp-header'];
      if (typeof h === 'string' && HEADER_NAME.test(h))
        out.push({ path: [...path, key], header: h });
      walk(sub, [...path, key]);
    }
  };
  walk(inputSchema, []);
  return out;
}

function primitive(v: unknown): string | undefined {
  if (typeof v === 'string') return v;
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number' && Number.isFinite(v)) {
    if (Number.isInteger(v) && !Number.isSafeInteger(v)) return undefined;
    return String(v);
  }
  return undefined;
}

/**
 * The headers a single JSON-RPC message needs. `paramsFor` gives the `x-mcp-header`
 * declarations of a tool, as learned from `tools/list`.
 */
export function bodyDerivedHeaders(
  msg: unknown,
  paramsFor: (tool: string) => readonly HeaderParam[] = () => [],
): Record<string, string> {
  if (!isObj(msg) || typeof msg.method !== 'string' || msg.id === undefined) return {};
  const params = isObj(msg.params) ? msg.params : undefined;
  const meta = isObj(params?._meta) ? params._meta : undefined;
  const version = meta?.[PROTOCOL_VERSION_META];
  if (typeof version !== 'string') return {};
  const out: Record<string, string> = {
    'mcp-protocol-version': version,
    'mcp-method': msg.method,
  };
  const field = Object.hasOwn(NAME_SOURCE, msg.method) ? NAME_SOURCE[msg.method] : undefined;
  const name = field === undefined ? undefined : params?.[field];
  if (typeof name === 'string') out['mcp-name'] = encodeHeaderValue(name);
  if (msg.method === 'tools/call' && typeof name === 'string') {
    const args = params?.arguments;
    for (const decl of paramsFor(name)) {
      let node: unknown = args;
      for (const key of decl.path) node = isObj(node) ? node[key] : undefined;
      const value = primitive(node);
      if (value !== undefined)
        out[`mcp-param-${decl.header.toLowerCase()}`] = encodeHeaderValue(value);
    }
  }
  return out;
}

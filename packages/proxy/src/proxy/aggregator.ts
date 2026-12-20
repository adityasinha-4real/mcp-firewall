import type { Readable, Writable } from 'node:stream';
import { blockedToolResult, isStatelessRequest } from '../actions/apply.js';
import {
  CancelledParamsSchema,
  INVALID_REQUEST,
  classifyLine,
  errorResponse,
  type JsonRpcRequest,
  type Message,
  type RequestId,
} from '../protocol/schemas.js';
import { DEFAULT_MAX_LINE_CHARS, LineWriter, readLines } from '../transport/stdio.js';
import type { ProxyEvent } from './session.js';
import { detectShadowing, shadowNotice } from './shadowing.js';

/**
 * Aggregator mode: one MCP endpoint in front of several upstream servers.
 *
 * Each upstream keeps its own `ProxySession` (policy, pinning, detection, audit); the aggregator
 * talks to each session's client side, a pair of streams (a "member"). It:
 * - merges handshakes (`initialize`, `server/discover`) and listings (`tools/list`,
 *   `prompts/list`, `resources/list`, `resources/templates/list`), following every member's pages
 *   itself, so the client gets one complete list;
 * - namespaces tool and prompt names as `server__name` and routes calls by the prefix (the one
 *   rewrite it makes to a request: the name, back to what the server knows). Resources keep their
 *   URIs and go to the server that listed them;
 * - forwards `subscriptions/listen` to every member under the client's id, passes on the first
 *   acknowledgement, and ends the subscription when every member has ended it;
 * - remaps the ids of server-initiated requests (sampling, elicitation, roots) so two servers can
 *   never collide, and maps the client's answer back;
 * - detects tool shadowing (`shadowing.ts`) across servers and, in `block` mode, withholds the
 *   tool and denies calls to it.
 *
 * Request ids from the client are kept: each member has its own id space, so the same id may be in
 * flight at several members (a fan-out) without ambiguity.
 */

export const NAMESPACE_SEPARATOR = '__';
export const METHOD_NOT_FOUND = -32601;
export const INVALID_PARAMS = -32602;
export const RESOURCE_NOT_FOUND = -32002;
const INTERNAL_ERROR = -32603;
const SUBSCRIPTION_ID = 'io.modelcontextprotocol/subscriptionId';
const MAX_PAGES = 100;

export type ShadowingMode = 'off' | 'alert' | 'block';

export interface Member {
  readonly name: string;
  /** Lines from the member (its session's client output). */
  readonly input: Readable;
  /** Lines to the member (its session's client input). */
  readonly output: Writable;
}

export interface AggregatorOptions {
  client: { input: Readable; output: Writable };
  members: readonly Member[];
  shadowing?: ShadowingMode;
  log?: (msg: string) => void;
  /** Decisions the aggregator makes itself (shadowing, unknown tools, rejected batches). */
  onEvent?: (event: ProxyEvent) => void;
  now?: () => number;
  maxLineChars?: number;
  endClientOutput?: boolean;
  serverInfo?: { name: string; version: string };
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const idKey = (id: RequestId): string => `${typeof id}:${String(id)}`;

/** Merge capability objects: keys from any member, booleans OR-ed, nested objects merged. */
export function mergeCapabilities(caps: readonly unknown[]): Json {
  const out: Json = {};
  for (const c of caps) {
    if (!isObj(c)) continue;
    for (const [k, v] of Object.entries(c)) {
      const cur = out[k];
      if (isObj(v)) out[k] = mergeCapabilities([isObj(cur) ? cur : {}, v]);
      else if (typeof v === 'boolean') out[k] = cur === true || v;
      else if (!(k in out)) out[k] = v;
    }
  }
  return out;
}

/** Split `server__name`; undefined when there is no known server prefix. */
export function splitNamespaced(
  name: string,
  servers: ReadonlySet<string>,
): { server: string; name: string } | undefined {
  const at = name.indexOf(NAMESPACE_SEPARATOR);
  if (at <= 0) return undefined;
  const server = name.slice(0, at);
  const rest = name.slice(at + NAMESPACE_SEPARATOR.length);
  return servers.has(server) && rest.length > 0 ? { server, name: rest } : undefined;
}

/** RFC 6570 level-1/2 template to a regex: `{x}` is one path segment, `{+x}` anything. */
function templateRegex(template: string): RegExp {
  let src = '';
  let last = 0;
  for (const m of template.matchAll(/\{(\+?)[^{}]{1,64}\}/gu)) {
    src += template.slice(last, m.index).replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
    src += m[1] === '+' ? '.{0,4096}' : '[^/?#]{1,1024}';
    last = m.index + m[0].length;
  }
  src += template.slice(last).replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  return new RegExp(`^${src}$`, 'u');
}

interface Collected {
  readonly member: string;
  readonly result?: Json;
  readonly error?: Json;
}

interface Fanout {
  readonly request: JsonRpcRequest;
  readonly waiting: Set<string>;
  readonly results: Collected[];
  /** Pages so far, per member, for list methods. */
  readonly pages: Map<string, unknown[]>;
  cancelled: boolean;
}

const LIST_KEYS: Readonly<Record<string, string>> = {
  'tools/list': 'tools',
  'prompts/list': 'prompts',
  'resources/list': 'resources',
  'resources/templates/list': 'resourceTemplates',
};
const FANOUT = new Set([
  'initialize',
  'server/discover',
  'logging/setLevel',
  'subscriptions/listen',
  ...Object.keys(LIST_KEYS),
]);
const BY_NAME = new Set(['tools/call', 'prompts/get']);
const BY_URI = new Set(['resources/read', 'resources/subscribe', 'resources/unsubscribe']);

export class Aggregator {
  private readonly toClient: LineWriter;
  private readonly members = new Map<string, { member: Member; writer: LineWriter }>();
  private readonly names: ReadonlySet<string>;
  private readonly log: (msg: string) => void;
  private readonly now: () => number;
  private readonly shadowing: ShadowingMode;
  /** Requests sent to exactly one member: client id -> member. */
  private readonly direct = new Map<string, string>();
  private readonly fanouts = new Map<string, Fanout>();
  /** Internal page requests: our id -> (fan-out key, member). */
  private readonly pageRequests = new Map<string, { fanout: string; member: string }>();
  /** Server-initiated requests: our id -> (member, the member's id). */
  private readonly serverRequests = new Map<string, { member: string; id: RequestId }>();
  /** Subscriptions whose acknowledgement went to the client. */
  private readonly acknowledged = new Set<string>();
  private readonly resourceOwner = new Map<string, string>();
  private readonly templateOwner: { re: RegExp; template: string; member: string }[] = [];
  /** Namespaced tools withheld for shadowing. */
  private readonly shadowWithheld = new Set<string>();
  /** A shadowing decision made while merging; recorded with the response that carries it. */
  private pendingShadow: { reason: string; action: 'redacted' | 'forwarded' } | undefined;
  private readonly ended = new Set<string>();
  private nextId = 1;
  private readonly nonce = Math.random().toString(36).slice(2, 8);

  constructor(private readonly opts: AggregatorOptions) {
    if (opts.members.length === 0) throw new Error('aggregator needs at least one member');
    this.toClient = new LineWriter(opts.client.output);
    for (const m of opts.members) {
      if (m.name.includes(NAMESPACE_SEPARATOR) || this.members.has(m.name))
        throw new Error(`bad or duplicate member name: ${m.name}`);
      this.members.set(m.name, { member: m, writer: new LineWriter(m.output) });
    }
    this.names = new Set(this.members.keys());
    this.log = opts.log ?? (() => undefined);
    this.now = opts.now ?? Date.now;
    this.shadowing = opts.shadowing ?? 'block';
  }

  start(): { clientDone: Promise<void>; membersDone: Promise<void> } {
    const clientDone = this.pumpClient();
    const membersDone = Promise.all(
      [...this.members.values()].map(({ member }) => this.pumpMember(member)),
    ).then(async () => {
      if (this.opts.endClientOutput ?? true) await this.toClient.end();
    });
    return { clientDone, membersDone };
  }

  async flush(): Promise<void> {
    await this.toClient.flush();
  }

  private ourId(kind: string): string {
    return `mcpfw-${kind}-${this.nonce}-${String(this.nextId++)}`;
  }

  private async send(member: string, value: unknown): Promise<void> {
    const m = this.members.get(member);
    if (m === undefined || this.ended.has(member)) return;
    await m.writer.write(typeof value === 'string' ? value : JSON.stringify(value));
  }

  // --- client -> members ----------------------------------------------------------------------

  private async pumpClient(): Promise<void> {
    const max = this.opts.maxLineChars ?? DEFAULT_MAX_LINE_CHARS;
    try {
      for await (const ev of readLines(this.opts.client.input, max)) {
        if ('oversized' in ev) {
          await this.toClient.write(errorResponse(null, INVALID_REQUEST, 'Message too large'));
          continue;
        }
        await this.fromClient(ev.line);
      }
    } catch (err) {
      this.log(`client stream error: ${String(err)}`);
    } finally {
      await Promise.all([...this.members.values()].map(({ writer }) => writer.end()));
    }
  }

  private async fromClient(line: string): Promise<void> {
    const c = classifyLine(line);
    if (!c.ok) {
      this.event(line, [], 'rejected', c.reason);
      const message = c.code === -32700 ? 'Parse error' : `Invalid Request: ${c.reason}`;
      await this.toClient.write(errorResponse(c.id, c.code, message));
      return;
    }
    if (c.batch) {
      // Batches left MCP in 2025-06-18; splitting one across servers isn't worth the risk.
      this.event(line, c.messages, 'rejected', 'batch in aggregator mode');
      const ids = c.messages.flatMap((m) => (m.kind === 'request' ? [m.message.id] : []));
      if (ids.length > 0)
        await this.toClient.write(
          JSON.stringify(
            ids.map(
              (id) =>
                JSON.parse(
                  errorResponse(
                    id,
                    INVALID_REQUEST,
                    'batches are not supported in aggregator mode',
                  ),
                ) as unknown,
            ),
          ),
        );
      return;
    }
    const m = c.messages[0];
    if (m === undefined) return;
    switch (m.kind) {
      case 'request':
        await this.clientRequest(line, m.message);
        return;
      case 'notification':
        await this.clientNotification(line, m);
        return;
      case 'result':
      case 'error': {
        // The client answering a server-initiated request.
        const id = m.message.id;
        const target = id === null ? undefined : this.serverRequests.get(idKey(id));
        if (id === null || target === undefined) {
          this.log(`dropped a client response to an unknown request ${JSON.stringify(id)}`);
          return;
        }
        this.serverRequests.delete(idKey(id));
        await this.send(target.member, { ...m.message, id: target.id });
        return;
      }
    }
  }

  private async clientRequest(line: string, req: JsonRpcRequest): Promise<void> {
    const params = isObj(req.params) ? req.params : {};
    if (req.method === 'ping') {
      await this.toClient.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          result: isStatelessRequest(req) ? { resultType: 'complete' } : {},
        }),
      );
      return;
    }
    if (FANOUT.has(req.method)) {
      await this.fanout(req);
      return;
    }
    if (BY_NAME.has(req.method)) {
      const name = typeof params.name === 'string' ? params.name : '';
      const target = splitNamespaced(name, this.names);
      if (target === undefined) {
        this.event(line, [{ kind: 'request', message: req }], 'blocked', `unknown tool ${name}`);
        await this.toClient.write(
          errorResponse(
            req.id,
            INVALID_PARAMS,
            `mcp-firewall: unknown ${req.method === 'tools/call' ? 'tool' : 'prompt'} "${name}" (names are server${NAMESPACE_SEPARATOR}name)`,
          ),
        );
        return;
      }
      if (req.method === 'tools/call' && this.shadowWithheld.has(name)) {
        const reason = `tool "${name}" was withheld: it looks like tool shadowing`;
        this.event(line, [{ kind: 'request', message: req }], 'blocked', reason);
        await this.toClient.write(blockedToolResult(req, reason));
        return;
      }
      await this.route(target.server, { ...req, params: { ...params, name: target.name } });
      return;
    }
    if (BY_URI.has(req.method)) {
      const uri = typeof params.uri === 'string' ? params.uri : '';
      const owner = this.ownerOfUri(uri);
      if (owner === undefined) {
        await this.toClient.write(
          errorResponse(req.id, RESOURCE_NOT_FOUND, `mcp-firewall: no server listed ${uri}`),
        );
        return;
      }
      await this.route(owner, line);
      return;
    }
    if (req.method === 'completion/complete') {
      const ref = isObj(params.ref) ? params.ref : {};
      if (ref.type === 'ref/prompt' && typeof ref.name === 'string') {
        const t = splitNamespaced(ref.name, this.names);
        if (t !== undefined) {
          await this.route(t.server, {
            ...req,
            params: { ...params, ref: { ...ref, name: t.name } },
          });
          return;
        }
      } else if (ref.type === 'ref/resource' && typeof ref.uri === 'string') {
        const owner =
          this.templateOwner.find((t) => t.template === ref.uri)?.member ??
          this.ownerOfUri(ref.uri);
        if (owner !== undefined) {
          await this.route(owner, line);
          return;
        }
      }
      await this.toClient.write(
        errorResponse(req.id, INVALID_PARAMS, 'mcp-firewall: completion target not found'),
      );
      return;
    }
    await this.toClient.write(
      errorResponse(
        req.id,
        METHOD_NOT_FOUND,
        `mcp-firewall: method "${req.method}" is not supported in aggregator mode`,
      ),
    );
  }

  private ownerOfUri(uri: string): string | undefined {
    return this.resourceOwner.get(uri) ?? this.templateOwner.find((t) => t.re.test(uri))?.member;
  }

  private async route(member: string, message: string | JsonRpcRequest): Promise<void> {
    const id =
      typeof message === 'string' ? (JSON.parse(message) as { id: RequestId }).id : message.id;
    this.direct.set(idKey(id), member);
    await this.send(member, message);
  }

  private async clientNotification(
    line: string,
    m: Extract<Message, { kind: 'notification' }>,
  ): Promise<void> {
    if (m.message.method === 'notifications/cancelled') {
      const p = CancelledParamsSchema.safeParse(m.message.params);
      if (!p.success) return;
      const key = idKey(p.data.requestId);
      const one = this.direct.get(key);
      if (one !== undefined) {
        this.direct.delete(key);
        await this.send(one, line);
        return;
      }
      const f = this.fanouts.get(key);
      if (f !== undefined) {
        f.cancelled = true;
        this.fanouts.delete(key);
        await Promise.all([...f.waiting].map((name) => this.send(name, line)));
      }
      return;
    }
    // initialized, roots/list_changed, progress for server requests...: every member.
    await Promise.all([...this.members.keys()].map((name) => this.send(name, line)));
  }

  // --- fan-out --------------------------------------------------------------------------------

  private async fanout(req: JsonRpcRequest): Promise<void> {
    const live = [...this.members.keys()].filter((n) => !this.ended.has(n));
    const key = idKey(req.id);
    const f: Fanout = {
      request: req,
      waiting: new Set(live),
      results: [],
      pages: new Map(),
      cancelled: false,
    };
    this.fanouts.set(key, f);
    if (live.length === 0) {
      await this.finish(key, f);
      return;
    }
    await Promise.all(live.map((name) => this.send(name, req)));
  }

  /** A member answered a fan-out (directly or through one of our page requests). */
  private async collect(key: string, member: string, msg: Json): Promise<void> {
    const f = this.fanouts.get(key);
    if (f === undefined || !f.waiting.has(member)) return;
    const listKey = LIST_KEYS[f.request.method];
    if (listKey !== undefined && isObj(msg.result)) {
      const items = msg.result[listKey];
      const pages = f.pages.get(member) ?? [];
      if (Array.isArray(items)) pages.push(...(items as unknown[]));
      f.pages.set(member, pages);
      const cursor = msg.result.nextCursor;
      if (typeof cursor === 'string' && cursor !== '' && pages.length < MAX_PAGES * 10_000) {
        const id = this.ourId('page');
        this.pageRequests.set(id, { fanout: key, member });
        const params = isObj(f.request.params) ? f.request.params : {};
        await this.send(member, {
          jsonrpc: '2.0',
          id,
          method: f.request.method,
          params: { ...params, cursor },
        });
        return;
      }
    }
    f.waiting.delete(member);
    f.results.push({
      member,
      ...(isObj(msg.result) ? { result: msg.result } : {}),
      ...(isObj(msg.error) ? { error: msg.error } : {}),
    });
    if (f.waiting.size === 0) await this.finish(key, f);
  }

  private async finish(key: string, f: Fanout): Promise<void> {
    this.fanouts.delete(key);
    if (f.cancelled) return;
    const req = f.request;
    const ok = f.results.filter((r) => r.result !== undefined);
    for (const r of f.results)
      if (r.error !== undefined)
        this.log(`server "${r.member}" failed ${req.method}: ${String(r.error.message)}`);
    if (ok.length === 0) {
      const first = f.results.find((r) => r.error !== undefined)?.error;
      await this.toClient.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          error: first ?? { code: INTERNAL_ERROR, message: 'mcp-firewall: no upstream answered' },
        }),
      );
      return;
    }
    this.pendingShadow = undefined;
    const result = this.merge(req, ok, f.pages);
    const line = JSON.stringify({ jsonrpc: '2.0', id: req.id, result });
    const shadow = this.takeShadow();
    if (shadow !== undefined) {
      // Recorded with the merged response, so the audit row has the method, id and payload.
      const c = classifyLine(line);
      const messages = c.ok ? c.messages : [];
      const at = this.now();
      this.opts.onEvent?.({
        from: 'server',
        raw: line,
        messages,
        related: messages.map(() => ({
          from: 'client' as const,
          id: req.id,
          method: req.method,
          sentAt: at,
          cancelled: false,
        })),
        action: shadow.action,
        reason: shadow.reason,
        at,
      });
    }
    await this.toClient.write(line);
  }

  private merge(
    req: JsonRpcRequest,
    ok: readonly Collected[],
    pages: ReadonlyMap<string, unknown[]>,
  ): Json {
    const results = ok.map((r) => r.result ?? {});
    const resultType = results.find((r) => typeof r.resultType === 'string')?.resultType;
    const rt = resultType === undefined ? {} : { resultType };
    const instructions = ok
      .flatMap((r) =>
        typeof r.result?.instructions === 'string' && r.result.instructions !== ''
          ? [`[${r.member}] ${r.result.instructions}`]
          : [],
      )
      .join('\n\n');
    const info = this.opts.serverInfo ?? { name: 'mcp-firewall', version: '0.0.0' };
    switch (req.method) {
      case 'initialize': {
        const versions = new Set(results.map((r) => r.protocolVersion));
        if (versions.size > 1)
          this.log(`upstreams negotiated different versions: ${[...versions].join(', ')}`);
        return {
          protocolVersion: results[0]?.protocolVersion,
          capabilities: mergeCapabilities(results.map((r) => r.capabilities)),
          serverInfo: info,
          ...(instructions === '' ? {} : { instructions }),
        };
      }
      case 'server/discover': {
        const lists = results.map((r) =>
          Array.isArray(r.supportedVersions) ? r.supportedVersions.map(String) : [],
        );
        const common = (lists[0] ?? []).filter((v) => lists.every((l) => l.includes(v)));
        if (common.length === 0) this.log('upstreams share no protocol version');
        return {
          supportedVersions: common.length > 0 ? common : (lists[0] ?? []),
          capabilities: mergeCapabilities(results.map((r) => r.capabilities)),
          ...(instructions === '' ? {} : { instructions }),
          ...rt,
        };
      }
      case 'subscriptions/listen':
        return { ...rt, _meta: { [SUBSCRIPTION_ID]: req.id } };
      case 'logging/setLevel':
        return { ...rt };
      default:
        return { ...this.mergeList(req.method, ok, pages), ...rt };
    }
  }

  private mergeList(
    method: string,
    ok: readonly Collected[],
    pages: ReadonlyMap<string, unknown[]>,
  ): Json {
    const listKey = LIST_KEYS[method] ?? 'items';
    const items: unknown[] = [];
    const perMember = ok.map((r) => ({ member: r.member, items: pages.get(r.member) ?? [] }));
    if (method === 'resources/list') this.resourceOwner.clear();
    if (method === 'resources/templates/list') this.templateOwner.length = 0;
    const toolsForShadowing: { server: string; tool: Json }[] = [];
    for (const { member, items: list } of perMember) {
      for (const it of list) {
        if (!isObj(it)) continue;
        if (method === 'tools/list' || method === 'prompts/list') {
          if (typeof it.name !== 'string') continue;
          if (method === 'tools/list') toolsForShadowing.push({ server: member, tool: it });
          items.push({ ...it, name: `${member}${NAMESPACE_SEPARATOR}${it.name}` });
        } else if (method === 'resources/list') {
          if (typeof it.uri === 'string') {
            if (this.resourceOwner.has(it.uri) && this.resourceOwner.get(it.uri) !== member) {
              this.log(`resource ${it.uri} listed by two servers; keeping the first`);
              continue;
            }
            this.resourceOwner.set(it.uri, member);
          }
          items.push(it);
        } else {
          if (typeof it.uriTemplate === 'string')
            this.templateOwner.push({
              re: templateRegex(it.uriTemplate),
              template: it.uriTemplate,
              member,
            });
          items.push(it);
        }
      }
    }
    if (method === 'tools/list')
      return { [listKey]: this.reviewShadowing(toolsForShadowing, items) };
    return { [listKey]: items };
  }

  /** The shadowing decision of the last merge, cleared on read. */
  private takeShadow(): { reason: string; action: 'redacted' | 'forwarded' } | undefined {
    const s = this.pendingShadow;
    this.pendingShadow = undefined;
    return s;
  }

  private reviewShadowing(
    tools: readonly { server: string; tool: Json }[],
    items: unknown[],
  ): unknown[] {
    if (this.shadowing === 'off') return items;
    const findings = detectShadowing(tools);
    const flagged = new Map<string, readonly string[]>(
      findings.map((f) => [`${f.server}${NAMESPACE_SEPARATOR}${f.tool}`, f.reasons] as const),
    );
    for (const name of [...this.shadowWithheld])
      if (!flagged.has(name)) this.shadowWithheld.delete(name);
    if (flagged.size === 0) return items;
    const summary = [...flagged].map(([n, r]) => `${n} (${r.join('; ')})`).join(', ');
    const reason = `shadowing: ${summary} (${this.shadowing === 'block' ? 'withheld' : 'alert only'})`;
    this.log(`WARNING ${reason}`);
    this.pendingShadow = { reason, action: this.shadowing === 'block' ? 'redacted' : 'forwarded' };
    if (this.shadowing !== 'block') return items;
    return items.map((it) => {
      const name = isObj(it) ? it.name : undefined;
      if (typeof name !== 'string') return it;
      const reasons = flagged.get(name);
      if (reasons === undefined) return it;
      this.shadowWithheld.add(name);
      return { name, description: shadowNotice(name, reasons), inputSchema: { type: 'object' } };
    });
  }

  // --- members -> client ----------------------------------------------------------------------

  private async pumpMember(member: Member): Promise<void> {
    const max = this.opts.maxLineChars ?? DEFAULT_MAX_LINE_CHARS;
    try {
      for await (const ev of readLines(member.input, max)) {
        if ('oversized' in ev) continue; // the member's session already enforces the limit
        await this.fromMember(member.name, ev.line);
      }
    } catch (err) {
      this.log(`server "${member.name}" stream error: ${String(err)}`);
    } finally {
      await this.memberEnded(member.name);
    }
  }

  private async memberEnded(name: string): Promise<void> {
    this.ended.add(name);
    this.log(`server "${name}" closed`);
    for (const [key, owner] of [...this.direct]) {
      if (owner !== name) continue;
      this.direct.delete(key);
      const raw = key.slice(key.indexOf(':') + 1);
      const id: RequestId = key.startsWith('number:') ? Number(raw) : raw;
      await this.toClient.write(
        errorResponse(id, INTERNAL_ERROR, `mcp-firewall: server "${name}" closed`),
      );
    }
    for (const [key, f] of [...this.fanouts]) {
      if (!f.waiting.has(name)) continue;
      f.waiting.delete(name);
      if (f.waiting.size === 0) await this.finish(key, f);
    }
  }

  private async fromMember(member: string, line: string): Promise<void> {
    let msg: Json;
    try {
      const v = JSON.parse(line) as unknown;
      if (!isObj(v)) return; // sessions never send batches to a client that sent none
      msg = v;
    } catch {
      return;
    }
    const id = msg.id as RequestId | undefined | null;
    const method = msg.method;

    if (typeof method === 'string' && id !== undefined && id !== null) {
      // A server-initiated request: give it an id no other server can produce.
      const ours = this.ourId(member);
      this.serverRequests.set(idKey(ours), { member, id });
      await this.toClient.write(JSON.stringify({ ...msg, id: ours }));
      return;
    }
    if (typeof method === 'string') {
      await this.memberNotification(member, msg, line);
      return;
    }
    if (id === undefined || id === null) {
      await this.toClient.write(line);
      return;
    }
    const page = typeof id === 'string' ? this.pageRequests.get(id) : undefined;
    if (page !== undefined) {
      this.pageRequests.delete(id as string);
      await this.collect(page.fanout, member, msg);
      return;
    }
    const key = idKey(id);
    if (this.fanouts.has(key)) {
      await this.collect(key, member, msg);
      return;
    }
    if (this.direct.get(key) === member) {
      this.direct.delete(key);
      await this.toClient.write(line);
      return;
    }
    this.log(`dropped a response from "${member}" to an unknown request ${JSON.stringify(id)}`);
  }

  private async memberNotification(member: string, msg: Json, line: string): Promise<void> {
    const params = isObj(msg.params) ? msg.params : {};
    if (msg.method === 'notifications/cancelled') {
      // The server gave up on one of its own requests: translate its id to ours.
      const target = params.requestId as RequestId | undefined;
      const entry = [...this.serverRequests].find(
        ([, v]) => v.member === member && target !== undefined && v.id === target,
      );
      if (entry === undefined) return;
      this.serverRequests.delete(entry[0]);
      const raw = entry[0].slice(entry[0].indexOf(':') + 1);
      await this.toClient.write(JSON.stringify({ ...msg, params: { ...params, requestId: raw } }));
      return;
    }
    if (msg.method === 'notifications/subscriptions/acknowledged') {
      const meta = isObj(params._meta) ? params._meta : {};
      const sub = JSON.stringify(meta[SUBSCRIPTION_ID] ?? null);
      if (this.acknowledged.has(sub)) return;
      this.acknowledged.add(sub);
    }
    await this.toClient.write(line);
  }

  private event(
    raw: string,
    messages: readonly Message[],
    action: 'blocked' | 'rejected',
    reason: string,
  ): void {
    this.opts.onEvent?.({
      from: 'client',
      raw,
      messages,
      related: messages.map(() => undefined),
      action,
      reason,
      at: this.now(),
    });
  }
}

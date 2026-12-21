import { PassThrough, Writable } from 'node:stream';
import { bodyDerivedHeaders, headerParams, type HeaderParam } from './mcp-headers.js';
import { DEFAULT_MAX_LINE_CHARS } from './stdio.js';

/**
 * Streamable HTTP client transport for an upstream MCP server (2025-11-25 and 2026-07-28).
 *
 * `HttpUpstream` looks like a spawned server to `ProxySession`: write JSON-RPC lines to `output`,
 * read the server's lines from `input`. Every line written is POSTed to the endpoint:
 * - a 202 means a notification or response was accepted;
 * - `application/json` carries the response;
 * - `text/event-stream` carries notifications and server requests, then the response.
 *
 * It keeps the `Mcp-Session-Id` the server assigns, sends `MCP-Protocol-Version` (negotiated in
 * `initialize`, or from a stateless request's `_meta`) and, for 2026-07-28 requests, the
 * body-derived `Mcp-Method` / `Mcp-Name` / `Mcp-Param-*` headers (`mcp-headers.ts`), opens the optional GET stream for
 * server-initiated messages when a session exists, and DELETEs the session on close.
 *
 * Fail closed: when a POSTed request gets no usable answer (network error, HTTP error, oversized
 * body, expired session), the session receives a JSON-RPC error for that id, never silence.
 */

const INTERNAL_ERROR = -32603;
const PROTOCOL_VERSION_META = 'io.modelcontextprotocol/protocolVersion';

export interface HttpUpstreamOptions {
  url: string;
  /** Extra headers (Authorization...). Never logged. */
  headers?: Readonly<Record<string, string>>;
  log?: (msg: string) => void;
  /** Largest response body or SSE event, in characters. */
  maxMessageChars?: number;
  /** Abort a POST whose response hasn't started after this long. Default 60 s. */
  connectTimeoutMs?: number;
  fetch?: typeof fetch;
  /** Retries for the GET stream when it drops. Default 5. */
  getStreamRetries?: number;
  retryDelayMs?: number;
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Parse a `text/event-stream` body into event data strings. */
export async function* sseEvents(
  body: ReadableStream<Uint8Array>,
  maxChars: number,
): AsyncGenerator<{ data: string; id?: string; event?: string }> {
  const decoder = new TextDecoder();
  let buf = '';
  let data: string[] = [];
  let size = 0;
  let id: string | undefined;
  let event: string | undefined;
  const reader = body.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      buf += done ? decoder.decode() : decoder.decode(value, { stream: true });
      let nl: number;
      while ((nl = buf.search(/\r\n|\r|\n/u)) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + (buf.startsWith('\r\n', nl) ? 2 : 1));
        if (line === '') {
          if (data.length > 0)
            yield {
              data: data.join('\n'),
              ...(id === undefined ? {} : { id }),
              ...(event === undefined ? {} : { event }),
            };
          data = [];
          size = 0;
          event = undefined;
          continue;
        }
        if (line.startsWith(':')) continue;
        const colon = line.indexOf(':');
        const field = colon === -1 ? line : line.slice(0, colon);
        let v = colon === -1 ? '' : line.slice(colon + 1);
        if (v.startsWith(' ')) v = v.slice(1);
        if (field === 'data') {
          size += v.length;
          if (size > maxChars) throw new Error(`SSE event over ${String(maxChars)} chars`);
          data.push(v);
        } else if (field === 'id') id = v;
        else if (field === 'event') event = v;
      }
      if (buf.length > maxChars) throw new Error(`SSE line over ${String(maxChars)} chars`);
      if (done) break;
    }
  } finally {
    reader.releaseLock();
  }
}

export class HttpUpstream {
  /** The server's messages, one JSON-RPC message per line. */
  readonly input = new PassThrough();
  /** Lines to send to the server. */
  readonly output: Writable;
  private sessionId: string | undefined;
  private protocolVersion: string | undefined;
  private readonly inflight = new Set<AbortController>();
  /** initialize requests in flight, so their result sets the protocol version. */
  private readonly initializeIds = new Set<string>();
  /** `x-mcp-header` declarations per tool, from the tools/list results this transport relays. */
  private readonly toolHeaderParams = new Map<string, readonly HeaderParam[]>();
  private getStreamOpen = false;
  private closed = false;
  private readonly log: (msg: string) => void;
  private readonly fetch: typeof fetch;
  private readonly maxChars: number;

  constructor(private readonly opts: HttpUpstreamOptions) {
    this.log = opts.log ?? (() => undefined);
    this.fetch = opts.fetch ?? globalThis.fetch;
    this.maxChars = opts.maxMessageChars ?? DEFAULT_MAX_LINE_CHARS;
    let pending = '';
    this.output = new Writable({
      decodeStrings: false,
      write: (chunk: Buffer | string, _enc, cb) => {
        pending += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
        let nl: number;
        while ((nl = pending.indexOf('\n')) !== -1) {
          const line = pending.slice(0, nl).trim();
          pending = pending.slice(nl + 1);
          if (line !== '') void this.post(line);
        }
        cb();
      },
      final: (cb) => {
        if (pending.trim() !== '') void this.post(pending.trim());
        void this.close().then(() => {
          cb();
        });
      },
    });
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    return {
      ...this.opts.headers,
      ...(this.sessionId === undefined ? {} : { 'mcp-session-id': this.sessionId }),
      ...(this.protocolVersion === undefined
        ? {}
        : { 'mcp-protocol-version': this.protocolVersion }),
      ...extra,
    };
  }

  private emit(msg: unknown): void {
    if (this.closed) return;
    this.input.write(`${JSON.stringify(msg)}\n`);
  }

  /** A message from the server: watch for the negotiated version, then pass it on. */
  private deliver(raw: string): void {
    let msg: unknown;
    try {
      msg = JSON.parse(raw);
    } catch {
      this.log(`dropped an unparseable message from ${this.opts.url}`);
      return;
    }
    for (const m of Array.isArray(msg) ? msg : [msg]) {
      if (!isObj(m) || m.id === undefined) continue;
      if (isObj(m.result) && Array.isArray(m.result.tools)) {
        for (const t of m.result.tools as unknown[]) {
          if (isObj(t) && typeof t.name === 'string')
            this.toolHeaderParams.set(t.name, headerParams(t.inputSchema));
        }
      }
      const key = JSON.stringify(m.id);
      if (this.initializeIds.delete(key) && isObj(m.result)) {
        const v = m.result.protocolVersion;
        if (typeof v === 'string') this.protocolVersion = v;
        if (this.sessionId !== undefined) void this.openGetStream();
      }
    }
    this.emit(msg);
  }

  private failRequest(id: unknown, message: string): void {
    if (typeof id !== 'string' && typeof id !== 'number') return;
    this.emit({
      jsonrpc: '2.0',
      id,
      error: { code: INTERNAL_ERROR, message: `mcp-firewall: ${message}` },
    });
  }

  private async post(line: string): Promise<void> {
    let msg: Json | undefined;
    try {
      const v = JSON.parse(line) as unknown;
      msg = isObj(v) ? v : undefined;
    } catch {
      msg = undefined;
    }
    const isRequest = msg !== undefined && typeof msg.method === 'string' && msg.id !== undefined;
    const id = isRequest ? msg?.id : undefined;
    if (isRequest && msg?.method === 'initialize') this.initializeIds.add(JSON.stringify(id));
    const params = isObj(msg?.params) ? msg.params : undefined;
    const meta = isObj(params?._meta) ? params._meta : undefined;
    const inlineVersion = meta?.[PROTOCOL_VERSION_META];
    if (typeof inlineVersion === 'string') this.protocolVersion = inlineVersion;

    const controller = new AbortController();
    this.inflight.add(controller);
    const timer = setTimeout(() => {
      controller.abort(new Error('timed out waiting for the response to start'));
    }, this.opts.connectTimeoutMs ?? 60_000);
    try {
      const res = await this.fetch(this.opts.url, {
        method: 'POST',
        headers: this.headers({
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          // 2026-07-28: Mcp-Method, Mcp-Name, Mcp-Param-* must mirror the body.
          ...bodyDerivedHeaders(msg, (tool) => this.toolHeaderParams.get(tool) ?? []),
        }),
        body: line,
        signal: controller.signal,
      });
      clearTimeout(timer);
      const sid = res.headers.get('mcp-session-id');
      if (sid !== null && sid !== '' && this.sessionId === undefined) this.sessionId = sid;
      if (res.status === 202) return;
      if (res.status === 404 && this.sessionId !== undefined) {
        this.log(`upstream ${this.opts.url} says the session expired`);
        this.sessionId = undefined;
        if (isRequest) this.failRequest(id, 'upstream session expired; reconnect the client');
        return;
      }
      if (!res.ok) {
        await res.body?.cancel();
        this.log(`upstream ${this.opts.url} answered HTTP ${String(res.status)}`);
        if (isRequest) this.failRequest(id, `upstream answered HTTP ${String(res.status)}`);
        return;
      }
      const type = (res.headers.get('content-type') ?? '').toLowerCase();
      if (type.startsWith('text/event-stream') && res.body !== null) {
        let answered = false;
        for await (const ev of sseEvents(res.body, this.maxChars)) {
          if (ev.event !== undefined && ev.event !== 'message') continue;
          if (ev.data.trim() === '') continue;
          if (isRequest && answersId(ev.data, id)) answered = true;
          this.deliver(ev.data);
        }
        if (isRequest && !answered && !this.closed && msg?.method !== 'subscriptions/listen')
          this.failRequest(id, 'upstream stream ended without a response');
        return;
      }
      const text = await readCapped(res, this.maxChars);
      if (text.trim() === '') {
        if (isRequest) this.failRequest(id, 'upstream sent an empty response');
        return;
      }
      this.deliver(text);
    } catch (err) {
      if (this.closed) return;
      const why = err instanceof Error ? err.message : String(err);
      this.log(`request to ${this.opts.url} failed: ${why}`);
      if (isRequest) this.failRequest(id, `upstream unreachable (${why})`);
    } finally {
      clearTimeout(timer);
      this.inflight.delete(controller);
    }
  }

  /** The optional GET stream for server-initiated messages (sessions only). */
  private async openGetStream(): Promise<void> {
    if (this.getStreamOpen || this.closed) return;
    this.getStreamOpen = true;
    const retries = this.opts.getStreamRetries ?? 5;
    for (let attempt = 0; attempt <= retries && !this.isClosed(); attempt++) {
      const controller = new AbortController();
      this.inflight.add(controller);
      try {
        const res = await this.fetch(this.opts.url, {
          method: 'GET',
          headers: this.headers({ accept: 'text/event-stream' }),
          signal: controller.signal,
        });
        if (res.status === 405) {
          await res.body?.cancel();
          return; // the server doesn't offer one
        }
        if (!res.ok || res.body === null) {
          await res.body?.cancel();
          this.log(`GET stream at ${this.opts.url}: HTTP ${String(res.status)}`);
        } else {
          for await (const ev of sseEvents(res.body, this.maxChars)) {
            if ((ev.event === undefined || ev.event === 'message') && ev.data.trim() !== '')
              this.deliver(ev.data);
          }
        }
      } catch (err) {
        if (this.isClosed()) return;
        this.log(
          `GET stream at ${this.opts.url} dropped: ${err instanceof Error ? err.message : String(err)}`,
        );
      } finally {
        this.inflight.delete(controller);
      }
      await new Promise((r) => setTimeout(r, this.opts.retryDelayMs ?? 1000));
    }
  }

  /** Read through a method: `closed` changes while awaits are pending. */
  private isClosed(): boolean {
    return this.closed;
  }

  /** Abort what is in flight, end the session (DELETE) and end `input`. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    for (const c of this.inflight) c.abort();
    if (this.sessionId !== undefined) {
      try {
        const res = await this.fetch(this.opts.url, {
          method: 'DELETE',
          headers: this.headers(),
          signal: AbortSignal.timeout(2000),
        });
        await res.body?.cancel();
      } catch {
        /* best effort: the server expires sessions on its own */
      }
    }
    this.input.end();
  }
}

function answersId(data: string, id: unknown): boolean {
  try {
    const v = JSON.parse(data) as unknown;
    const list = Array.isArray(v) ? v : [v];
    return list.some(
      (m) => isObj(m) && m.id === id && m.method === undefined && ('result' in m || 'error' in m),
    );
  } catch {
    return false;
  }
}

async function readCapped(res: Response, max: number): Promise<string> {
  if (res.body === null) return '';
  const reader = (res.body as ReadableStream<Uint8Array>).getReader();
  const decoder = new TextDecoder();
  let out = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    out += decoder.decode(value, { stream: true });
    if (out.length > max) {
      await reader.cancel();
      throw new Error(`response over ${String(max)} chars`);
    }
  }
  return out + decoder.decode();
}

/** Expand `${NAME}` from the environment in header values; a missing variable is an error. */
export function expandHeaders(
  headers: Readonly<Record<string, string>>,
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = v.replace(/\$\{([A-Za-z_][A-Za-z0-9_]{0,127})\}/gu, (_, name: string) => {
      const value = env[name];
      if (value === undefined) throw new Error(`header ${k} needs environment variable ${name}`);
      return value;
    });
  }
  return out;
}

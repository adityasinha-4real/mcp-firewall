import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import { ProxySession } from '../src/proxy/session.js';
import { HttpUpstream, expandHeaders, sseEvents } from '../src/transport/http.js';
import { LineReader } from './helpers.js';

type Json = Record<string, unknown>;

interface Seen {
  method: string;
  headers: IncomingMessage['headers'];
  body: Json | undefined;
}

/** A Streamable HTTP MCP server for tests. */
async function startServer(opts: { session?: boolean; getStream?: boolean } = {}) {
  const seen: Seen[] = [];
  let getRes: ServerResponse | undefined;
  const sse = (res: ServerResponse, messages: Json[], end = true): void => {
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    for (const m of messages) res.write(`event: message\ndata: ${JSON.stringify(m)}\n\n`);
    if (end) res.end();
  };
  const server: Server = createServer((req, res) => {
    let raw = '';
    req.on('data', (d: Buffer) => (raw += d.toString()));
    req.on('end', () => {
      const body = raw === '' ? undefined : (JSON.parse(raw) as Json);
      seen.push({ method: req.method ?? '', headers: req.headers, body });
      if (req.method === 'DELETE') {
        res.writeHead(200).end();
        return;
      }
      if (req.method === 'GET') {
        if (opts.getStream !== true) {
          res.writeHead(405).end();
          return;
        }
        getRes = res;
        sse(res, [{ jsonrpc: '2.0', id: 'srv-1', method: 'roots/list' }], false);
        return;
      }
      if (body === undefined) {
        res.writeHead(400).end();
        return;
      }
      if (body.id === undefined || body.method === undefined) {
        res.writeHead(202).end();
        return;
      }
      const params = (body.params ?? {}) as Json;
      const reply = (result: Json, headers: Record<string, string> = {}): void => {
        res.writeHead(200, { 'content-type': 'application/json', ...headers });
        // Pretty-printed on purpose: the transport must turn it into one line.
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }, null, 2));
      };
      switch (body.method) {
        case 'initialize':
          reply(
            {
              protocolVersion: '2025-11-25',
              capabilities: { tools: {} },
              serverInfo: { name: 'http', version: '1' },
            },
            opts.session === true ? { 'mcp-session-id': 'sess-42' } : {},
          );
          return;
        case 'tools/call':
          sse(res, [
            {
              jsonrpc: '2.0',
              method: 'notifications/progress',
              params: { progressToken: 7, progress: 1 },
            },
            {
              jsonrpc: '2.0',
              id: body.id,
              result: {
                content: [
                  { type: 'text', text: String((params.arguments as Json | undefined)?.text) },
                ],
              },
            },
          ]);
          return;
        case 'test/fail':
          res.writeHead(500).end('boom');
          return;
        case 'test/truncated':
          sse(res, [
            {
              jsonrpc: '2.0',
              method: 'notifications/message',
              params: { level: 'info', data: 'x' },
            },
          ]);
          return;
        case 'test/big':
          reply({ blob: 'x'.repeat(5000) });
          return;
        case 'test/expired':
          res.writeHead(404).end();
          return;
        default:
          reply({ echoed: body.method });
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}/mcp`;
  return {
    url,
    seen,
    close: () =>
      new Promise<void>((resolve) => {
        getRes?.end();
        server.closeAllConnections();
        server.close(() => {
          resolve();
        });
      }),
  };
}

const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const c of cleanups.splice(0).reverse()) await c();
});

async function connect(
  opts: Parameters<typeof startServer>[0] = {},
  extra: Partial<ConstructorParameters<typeof HttpUpstream>[0]> = {},
) {
  const srv = await startServer(opts);
  const logs: string[] = [];
  const up = new HttpUpstream({
    url: srv.url,
    log: (m) => logs.push(m),
    retryDelayMs: 10,
    ...extra,
  });
  cleanups.push(srv.close, () => up.close());
  const out = new LineReader(up.input);
  const send = (m: Json): void => {
    up.output.write(`${JSON.stringify(m)}\n`);
  };
  return { srv, up, out, send, logs };
}

const containing = (text: string): unknown => expect.stringContaining(text) as unknown;

const posts = (seen: Seen[]): Seen[] => seen.filter((s) => s.method === 'POST');

describe('sseEvents', () => {
  it('parses multi-line data, comments, ids and CRLF', async () => {
    const text =
      ': hello\r\nid: 1\r\nevent: message\r\ndata: {"a":\r\ndata: 1}\r\n\r\ndata: two\n\n';
    const body = new Response(text).body;
    if (body === null) throw new Error('no body');
    const got = [];
    for await (const ev of sseEvents(body, 1000)) got.push(ev);
    expect(got).toEqual([
      { data: '{"a":\n1}', id: '1', event: 'message' },
      { data: 'two', id: '1' },
    ]);
  });

  it('refuses an oversized event', async () => {
    const body = new Response(`data: ${'x'.repeat(50)}\n\n`).body;
    if (body === null) throw new Error('no body');
    await expect(async () => {
      for await (const ev of sseEvents(body, 10)) expect(ev).toBeUndefined();
    }).rejects.toThrow(/over 10/u);
  });
});

describe('expandHeaders', () => {
  it('expands environment variables and refuses missing ones', () => {
    expect(expandHeaders({ authorization: 'Bearer ${TOKEN}' }, { TOKEN: 't0k' })).toEqual({
      authorization: 'Bearer t0k',
    });
    expect(() => expandHeaders({ authorization: 'Bearer ${NOPE}' }, {})).toThrow(/NOPE/u);
  });
});

describe('HttpUpstream', () => {
  it('posts each message, keeps the session id and the negotiated version', async () => {
    const { srv, out, send } = await connect({ session: true });
    send({
      jsonrpc: '2.0',
      id: 0,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25' },
    });
    const init = await out.next();
    expect(init).toMatchObject({ id: 0, result: { serverInfo: { name: 'http' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    send({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    expect(await out.next()).toMatchObject({ id: 1, result: { echoed: 'tools/list' } });
    const p = posts(srv.seen);
    expect(p[0]?.headers['mcp-session-id']).toBeUndefined();
    expect(p[0]?.headers.accept).toContain('text/event-stream');
    for (const later of p.slice(1)) {
      expect(later.headers['mcp-session-id']).toBe('sess-42');
      expect(later.headers['mcp-protocol-version']).toBe('2025-11-25');
    }
  });

  it('delivers an SSE response: notifications first, then the result', async () => {
    const { out, send } = await connect();
    send({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'hi' } },
    });
    expect(await out.next()).toMatchObject({ method: 'notifications/progress' });
    expect(await out.next()).toMatchObject({ id: 5, result: { content: [{ text: 'hi' }] } });
  });

  it('turns HTTP errors, truncated streams and oversized bodies into JSON-RPC errors', async () => {
    const { out, send } = await connect({}, { maxMessageChars: 1000 });
    send({ jsonrpc: '2.0', id: 'f', method: 'test/fail' });
    expect(await out.next()).toMatchObject({
      id: 'f',
      error: { code: -32603, message: containing('HTTP 500') },
    });
    send({ jsonrpc: '2.0', id: 't', method: 'test/truncated' });
    expect(await out.next()).toMatchObject({ method: 'notifications/message' });
    expect(await out.next()).toMatchObject({
      id: 't',
      error: { message: containing('without a response') },
    });
    send({ jsonrpc: '2.0', id: 'b', method: 'test/big' });
    expect(await out.next()).toMatchObject({
      id: 'b',
      error: { message: containing('over 1000') },
    });
  });

  it('fails a request closed when the server is unreachable', async () => {
    const up = new HttpUpstream({ url: 'http://127.0.0.1:9/mcp', connectTimeoutMs: 2000 });
    cleanups.push(() => up.close());
    const out = new LineReader(up.input);
    up.output.write(`${JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/list' })}\n`);
    expect(await out.next(5000)).toMatchObject({
      id: 9,
      error: { code: -32603, message: containing('unreachable') },
    });
  });

  it('reports an expired session for the request', async () => {
    const { out, send } = await connect({ session: true });
    send({ jsonrpc: '2.0', id: 0, method: 'initialize', params: {} });
    await out.next();
    send({ jsonrpc: '2.0', id: 1, method: 'test/expired' });
    expect(await out.next()).toMatchObject({
      id: 1,
      error: { message: containing('session expired') },
    });
  });

  it('opens the GET stream for server requests, and posts the client answer back', async () => {
    const { srv, out, send } = await connect({ session: true, getStream: true });
    send({ jsonrpc: '2.0', id: 0, method: 'initialize', params: {} });
    await out.next();
    const serverRequest = await out.next();
    expect(serverRequest).toMatchObject({ id: 'srv-1', method: 'roots/list' });
    send({ jsonrpc: '2.0', id: 'srv-1', result: { roots: [] } });
    await new Promise((r) => setTimeout(r, 100));
    const gets = srv.seen.filter((s) => s.method === 'GET');
    expect(gets[0]?.headers['mcp-session-id']).toBe('sess-42');
    expect(posts(srv.seen).at(-1)?.body).toMatchObject({ id: 'srv-1', result: { roots: [] } });
  });

  it('sends the version from a stateless request and deletes the session on close', async () => {
    const { srv, up, out, send } = await connect({ session: true });
    send({ jsonrpc: '2.0', id: 0, method: 'initialize', params: {} });
    await out.next();
    send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/list',
      params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } },
    });
    await out.next();
    expect(posts(srv.seen).at(-1)?.headers['mcp-protocol-version']).toBe('2026-07-28');
    await up.close();
    const del = srv.seen.find((s) => s.method === 'DELETE');
    expect(del?.headers['mcp-session-id']).toBe('sess-42');
  });

  it('works under a ProxySession: policy still applies before anything is posted', async () => {
    const srv = await startServer();
    const up = new HttpUpstream({ url: srv.url });
    cleanups.push(srv.close, () => up.close());
    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    new ProxySession({
      client: { input: clientIn, output: clientOut },
      upstream: { input: up.input, output: up.output },
      policy: (call) =>
        call.tool === 'echo'
          ? { action: 'allow', rule: 'test' }
          : { action: 'deny', rule: 'test', reason: 'not allowed' },
    }).start();
    const client = new LineReader(clientOut);
    const call = (id: number, name: string): void => {
      clientIn.write(
        `${JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: { text: 'ok' } } })}\n`,
      );
    };
    call(1, 'danger');
    expect(await client.next()).toMatchObject({ id: 1, result: { isError: true } });
    call(2, 'echo');
    expect(await client.next()).toMatchObject({ method: 'notifications/progress' });
    expect(await client.next()).toMatchObject({ id: 2, result: { content: [{ text: 'ok' }] } });
    expect(posts(srv.seen).map((s) => (s.body?.params as Json).name)).toEqual(['echo']);
  });
});

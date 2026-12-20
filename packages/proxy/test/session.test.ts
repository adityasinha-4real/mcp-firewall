import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import { ProxySession, type ProxyEvent } from '../src/proxy/session.js';
import { runFakeUpstream } from './fake-upstream.js';
import { LineReader } from './helpers.js';

interface Harness {
  /** What the client sends. */
  send: (msg: string | Record<string, unknown>) => void;
  /** What the client receives. */
  client: LineReader;
  events: ProxyEvent[];
  logs: string[];
  session: ProxySession;
  closeClient: () => void;
  upstreamExit: Promise<number>;
  done: { clientDone: Promise<void>; serverDone: Promise<void> };
}

const open: Harness[] = [];

function harness(): Harness {
  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const toUpstream = new PassThrough();
  const fromUpstream = new PassThrough();
  let exit: (code: number) => void = () => undefined;
  const upstreamExit = new Promise<number>((resolve) => (exit = resolve));
  void runFakeUpstream(toUpstream, fromUpstream, (code) => {
    exit(code);
    fromUpstream.end();
  });

  const events: ProxyEvent[] = [];
  const logs: string[] = [];
  const session = new ProxySession({
    client: { input: clientIn, output: clientOut },
    upstream: { input: fromUpstream, output: toUpstream },
    onEvent: (e) => events.push(e),
    log: (m) => logs.push(m),
  });
  const done = session.start();
  const h: Harness = {
    send: (msg) => clientIn.write(`${typeof msg === 'string' ? msg : JSON.stringify(msg)}\n`),
    client: new LineReader(clientOut),
    events,
    logs,
    session,
    closeClient: () => clientIn.end(),
    upstreamExit,
    done,
  };
  open.push(h);
  return h;
}

afterEach(() => {
  for (const h of open.splice(0)) h.closeClient();
});

const req = (id: string | number, method: string, params?: Record<string, unknown>) => ({
  jsonrpc: '2.0',
  id,
  method,
  ...(params ? { params } : {}),
});

describe('transparent forwarding', () => {
  it('runs the 2025-11-25 handshake and a tool call unchanged', async () => {
    const h = harness();
    h.send(
      req(0, 'initialize', {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 't', version: '1' },
      }),
    );
    expect(await h.client.next()).toEqual({
      jsonrpc: '2.0',
      id: 0,
      result: {
        protocolVersion: '2025-11-25',
        capabilities: { tools: {} },
        serverInfo: { name: 'fake-upstream', version: '0.0.0' },
      },
    });
    h.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    h.send(req(1, 'tools/list'));
    expect(((await h.client.next()).result as { tools: { name: string }[] }).tools[0]?.name).toBe(
      'echo',
    );
    h.send(req(2, 'tools/call', { name: 'echo', arguments: { text: 'hi' } }));
    expect(await h.client.next()).toEqual({
      jsonrpc: '2.0',
      id: 2,
      result: { content: [{ type: 'text', text: 'hi' }], isError: false },
    });
  });

  it('works with the stateless 2026-07-28 style (no initialize, version in _meta)', async () => {
    const h = harness();
    h.send(
      req('r1', 'tools/list', {
        _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' },
      }),
    );
    expect((await h.client.next()).id).toBe('r1');
  });

  it('forwards the original bytes: field order, spacing, unicode escapes and unknown fields', async () => {
    const h = harness();
    const line =
      '{"method":"test/echo_raw", "id":"ü-1","jsonrpc":"2.0","params":{"z":1,"a":"\\u00e9"},"x-vendor":[1,2]}';
    h.send(line);
    const reply = await h.client.next();
    expect(reply.id).toBe('ü-1');
    expect((reply.result as { raw: string }).raw).toBe(line);
  });

  it('forwards the upstream reply byte for byte', async () => {
    const h = harness();
    const raw = '{"id":7,  "result":{"b":2,"a":1},"jsonrpc":"2.0"}';
    h.send(req(7, 'test/write_raw', { line: raw }));
    expect(await h.client.nextLine()).toBe(raw);
  });

  it('preserves string, integer and large ids', async () => {
    const h = harness();
    for (const id of ['abc', 0, -3, 9007199254740991, '1']) {
      h.send(req(id, 'tools/list'));
      expect((await h.client.next()).id).toBe(id);
    }
  });

  it('passes unknown methods through and relays the upstream error', async () => {
    const h = harness();
    h.send(req(3, 'vendor/whatever'));
    expect(await h.client.next()).toMatchObject({ id: 3, error: { code: -32601 } });
  });

  it('forwards notifications from the client', async () => {
    const h = harness();
    h.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    h.send({ jsonrpc: '2.0', method: 'notifications/roots/list_changed' });
    h.send(req(1, 'test/notifications'));
    expect((await h.client.next()).result).toEqual({
      methods: ['notifications/initialized', 'notifications/roots/list_changed'],
    });
  });
});

describe('cancellation and progress', () => {
  it('forwards notifications/cancelled and marks the request cancelled', async () => {
    const h = harness();
    h.send(req(10, 'test/slow'));
    h.send({
      jsonrpc: '2.0',
      method: 'notifications/cancelled',
      params: { requestId: 10, reason: 'user' },
    });
    h.send(req(11, 'test/cancelled'));
    expect((await h.client.next()).result).toEqual({ ids: [10] });
    const cancel = h.events.find((e) =>
      e.messages.some(
        (m) => m.kind === 'notification' && m.message.method === 'notifications/cancelled',
      ),
    );
    expect(cancel?.related[0]).toMatchObject({ id: 10, method: 'test/slow', cancelled: true });
  });

  it('forwards progress notifications and links them to their request', async () => {
    const h = harness();
    h.send(
      req(20, 'tools/call', {
        name: 'echo',
        arguments: { text: 'x' },
        _meta: { progressToken: 'p-20' },
      }),
    );
    expect(await h.client.next()).toEqual({
      jsonrpc: '2.0',
      method: 'notifications/progress',
      params: { progressToken: 'p-20', progress: 1, total: 2 },
    });
    expect((await h.client.next()).params).toMatchObject({ progress: 2 });
    expect((await h.client.next()).id).toBe(20);
    const progress = h.events.filter(
      (e) => e.from === 'server' && e.messages[0]?.kind === 'notification',
    );
    expect(progress.map((e) => e.related[0]?.id)).toEqual([20, 20]);
  });
});

describe('server-to-client requests', () => {
  it('relays a server request whose id collides with a client id, and routes the reply back', async () => {
    const h = harness();
    h.send(req(1, 'test/ask_client'));
    const ask = await h.client.next();
    expect(ask).toEqual({ jsonrpc: '2.0', id: 1, method: 'roots/list' });
    h.send({ jsonrpc: '2.0', id: 1, result: { roots: [] } });
    const answer = await h.client.next();
    expect(answer.id).toBe(1);
    expect(answer.result).toEqual({ clientSaid: { jsonrpc: '2.0', id: 1, result: { roots: [] } } });
    const reply = h.events.find((e) => e.from === 'client' && e.messages[0]?.kind === 'result');
    expect(reply?.related[0]).toMatchObject({ from: 'server', method: 'roots/list' });
  });
});

describe('fail closed on invalid input', () => {
  it('answers a client parse error itself and forwards nothing', async () => {
    const h = harness();
    h.send('{"jsonrpc":"2.0","id":1,"method":');
    expect(await h.client.next()).toEqual({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32700, message: 'Parse error' },
    });
    h.send(req(2, 'test/notifications'));
    expect((await h.client.next()).result).toEqual({ methods: [] });
    expect(h.events[0]).toMatchObject({ from: 'client', action: 'rejected' });
  });

  it('rejects an invalid client request with its id and does not forward it', async () => {
    const h = harness();
    h.send({ jsonrpc: '1.0', id: 5, method: 'tools/call' });
    expect(await h.client.next()).toMatchObject({ id: 5, error: { code: -32600 } });
  });

  it('rejects an oversized client message', async () => {
    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const session = new ProxySession({
      client: { input: clientIn, output: clientOut },
      upstream: { input: new PassThrough(), output: new PassThrough() },
      maxLineChars: 50,
    });
    session.start();
    const reader = new LineReader(clientOut);
    clientIn.write(`${JSON.stringify(req(1, 'x', { pad: 'y'.repeat(100) }))}\n`);
    expect(await reader.next()).toMatchObject({
      id: null,
      error: { code: -32600, message: 'Message too large' },
    });
    clientIn.end();
  });

  it('drops invalid upstream output without logging its content', async () => {
    const h = harness();
    h.send(req(1, 'test/write_raw', { line: 'not json sk-secret-123' }));
    h.send(req(2, 'tools/list'));
    expect((await h.client.next()).id).toBe(2);
    expect(h.logs.join('\n')).toMatch(/dropped an invalid upstream message/);
    expect(h.logs.join('\n')).not.toContain('sk-secret');
  });

  it('answers a client request whose upstream response is malformed, so the client never hangs', async () => {
    const h = harness();
    h.send(req(9, 'test/write_raw', { line: '{"jsonrpc":"2.0","id":9,"result":"oops"}' }));
    expect(await h.client.next()).toMatchObject({ id: 9, error: { code: -32603 } });
  });
});

describe('lifecycle', () => {
  it('closes the upstream stdin when the client disconnects', async () => {
    const h = harness();
    h.closeClient();
    await h.done.clientDone;
    await h.done.serverDone; // the fake ends its stdout when its stdin ends
  });

  it('ends the client stream when the upstream exits', async () => {
    const h = harness();
    h.send(req(1, 'test/exit', { code: 3 }));
    expect(await h.upstreamExit).toBe(3);
    await h.done.serverDone;
    await expect(h.client.nextLine(200)).rejects.toThrow(/ended/);
  });
});

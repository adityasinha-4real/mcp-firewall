import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import type { ToolPolicy } from '../src/config/schema.js';
import { decide } from '../src/policy/engine.js';
import { ProxySession, type Approver, type ProxyEvent } from '../src/proxy/session.js';
import { runFakeUpstream } from './fake-upstream.js';
import { LineReader } from './helpers.js';

const POLICY: Record<string, ToolPolicy> = {
  echo: { action: 'allow' },
  rm_rf: { action: 'deny' },
  write_file: { action: 'require_approval' },
};

const open: (() => void)[] = [];
afterEach(() => {
  for (const close of open.splice(0)) close();
});

function harness(opts: { approver?: Approver; approvalTimeoutMs?: number } = {}) {
  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const toUp = new PassThrough();
  const fromUp = new PassThrough();
  void runFakeUpstream(toUp, fromUp, () => fromUp.end());
  const events: ProxyEvent[] = [];
  const session = new ProxySession({
    client: { input: clientIn, output: clientOut },
    upstream: { input: fromUp, output: toUp },
    server: 'fake',
    policy: (call) => decide(call, { tools: POLICY }),
    onEvent: (e) => events.push(e),
    ...opts,
  });
  session.start();
  open.push(() => clientIn.end());
  const client = new LineReader(clientOut);
  let nextId = 1000;
  return {
    events,
    client,
    send: (m: unknown) => clientIn.write(`${typeof m === 'string' ? m : JSON.stringify(m)}\n`),
    /** Tool calls the upstream actually received. */
    received: async (): Promise<string[]> => {
      const id = nextId++;
      clientIn.write(`${JSON.stringify({ jsonrpc: '2.0', id, method: 'test/received' })}\n`);
      for (;;) {
        const msg = await client.next();
        if (msg.id === id) return (msg.result as { calls: string[] }).calls;
      }
    },
  };
}

const callReq = (id: number | string, name: string, extraParams: Record<string, unknown> = {}) => ({
  jsonrpc: '2.0',
  id,
  method: 'tools/call',
  params: { name, arguments: { text: 'x' }, ...extraParams },
});

const blockedText = (msg: Record<string, unknown>): string => {
  const result = msg.result as { isError: boolean; content: { text: string }[] };
  expect(result.isError).toBe(true);
  return result.content[0]?.text ?? '';
};

describe('session policy: allow / deny', () => {
  it('forwards an allowed call', async () => {
    const h = harness();
    h.send(callReq(1, 'echo'));
    expect((await h.client.next()).result).toMatchObject({ isError: false });
    expect(await h.received()).toEqual(['echo']);
    expect(h.events[0]?.decisions?.[0]).toEqual({ action: 'allow', rule: 'tools.echo' });
  });

  it('answers a denied call itself with an isError result, and the upstream never sees it', async () => {
    const h = harness();
    h.send(callReq(2, 'rm_rf'));
    const reply = await h.client.next();
    expect(reply.id).toBe(2);
    expect(blockedText(reply)).toMatch(
      /\[mcp-firewall\] Tool call blocked: tool "rm_rf" is denied by tools\.rm_rf/,
    );
    expect(reply.result).not.toHaveProperty('resultType');
    expect(await h.received()).toEqual([]);
    expect(h.events[0]).toMatchObject({ action: 'blocked', decisions: [{ action: 'deny' }] });
  });

  it('denies a tool missing from the policy', async () => {
    const h = harness();
    h.send(callReq(3, 'not_listed'));
    expect(blockedText(await h.client.next())).toMatch(/not in the policy/);
    expect(await h.received()).toEqual([]);
  });

  it('adds resultType for a 2026-07-28 style request', async () => {
    const h = harness();
    h.send(
      callReq(4, 'rm_rf', { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } }),
    );
    expect((await h.client.next()).result).toMatchObject({ resultType: 'complete', isError: true });
  });

  it('denies a tools/call without a name', async () => {
    const h = harness();
    h.send({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { arguments: {} } });
    expect(blockedText(await h.client.next())).toMatch(/without a tool name/);
  });

  it('leaves other methods alone', async () => {
    const h = harness();
    h.send({ jsonrpc: '2.0', id: 6, method: 'tools/list' });
    expect((await h.client.next()).id).toBe(6);
  });
});

describe('session policy: require_approval', () => {
  it('denies when no approver is configured (fail closed)', async () => {
    const h = harness();
    h.send(callReq(10, 'write_file'));
    expect(blockedText(await h.client.next())).toMatch(
      /requires approval .*no approver is configured/,
    );
    expect(await h.received()).toEqual([]);
  });

  it('forwards the call when the approver says yes', async () => {
    const seen: unknown[] = [];
    const h = harness({
      approver: (req) => {
        seen.push(req);
        return Promise.resolve(true);
      },
    });
    h.send(callReq(11, 'write_file'));
    expect((await h.client.next()).result).toMatchObject({ isError: false });
    expect(await h.received()).toEqual(['write_file']);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({
      call: { server: 'fake', tool: 'write_file', args: { text: 'x' } },
    });
    expect((seen[0] as { reason: string }).reason).toMatch(/requires approval/);
    const forwarded = h.events.find((e) => e.action === 'forwarded' && e.decisions !== undefined);
    expect(forwarded?.decisions?.[0]).toEqual({
      action: 'allow',
      rule: 'tools.write_file (approved)',
    });
  });

  it('blocks the call when the approver says no', async () => {
    const h = harness({ approver: () => Promise.resolve(false) });
    h.send(callReq(12, 'write_file'));
    expect(blockedText(await h.client.next())).toMatch(/approval denied/);
    expect(await h.received()).toEqual([]);
  });

  it('blocks when the approver throws', async () => {
    const h = harness({ approver: () => Promise.reject(new Error('boom')) });
    h.send(callReq(13, 'write_file'));
    expect(blockedText(await h.client.next())).toMatch(/approver failed/);
  });

  it('blocks on timeout and aborts the approver', async () => {
    let aborted = false;
    const h = harness({
      approvalTimeoutMs: 30,
      approver: (_req, signal) =>
        new Promise((resolve) => {
          signal.addEventListener('abort', () => {
            aborted = true;
            resolve(true); // too late: must still be blocked
          });
        }),
    });
    h.send(callReq(14, 'write_file'));
    expect(blockedText(await h.client.next())).toMatch(/timed out after 30 ms/);
    expect(aborted).toBe(true);
    expect(await h.received()).toEqual([]);
  });

  it('keeps other traffic flowing while a call waits for approval', async () => {
    let approve: (ok: boolean) => void = () => undefined;
    const h = harness({ approver: () => new Promise((resolve) => (approve = resolve)) });
    h.send(callReq(15, 'write_file'));
    h.send(callReq(16, 'echo'));
    expect((await h.client.next()).id).toBe(16);
    approve(true);
    expect((await h.client.next()).id).toBe(15);
  });

  it('a cancel during approval aborts it, sends nothing back and never reaches the upstream', async () => {
    let signalSeen: AbortSignal | undefined;
    const h = harness({
      approver: (_req, signal) => {
        signalSeen = signal;
        return new Promise(() => undefined);
      },
    });
    h.send(callReq(17, 'write_file'));
    await new Promise((r) => setTimeout(r, 10));
    h.send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 17 } });
    await new Promise((r) => setTimeout(r, 10));
    expect(signalSeen?.aborted).toBe(true);
    expect(await h.received()).toEqual([]);
    expect(await h.client.silentFor(50)).toBe(true);
    expect(h.events.map((e) => e.action)).toEqual(['handled', 'blocked', 'forwarded', 'forwarded']);
  });
});

describe('session policy: legacy batches', () => {
  it('forwards a batch whose calls are all allowed', async () => {
    const h = harness();
    h.send(JSON.stringify([callReq(20, 'echo'), { jsonrpc: '2.0', id: 21, method: 'tools/list' }]));
    const ids = [(await h.client.next()).id, (await h.client.next()).id];
    expect(ids.sort()).toEqual([20, 21]);
  });

  it('refuses a whole batch that contains a blocked call, answering every request in it', async () => {
    const h = harness();
    h.send(
      JSON.stringify([
        callReq(22, 'echo'),
        callReq(23, 'rm_rf'),
        { jsonrpc: '2.0', id: 24, method: 'tools/list' },
        { jsonrpc: '2.0', method: 'notifications/initialized' },
      ]),
    );
    const replies = JSON.parse(await h.client.nextLine()) as Record<string, unknown>[];
    expect(replies.map((r) => r.id)).toEqual([22, 23, 24]);
    expect(blockedText(replies[0] ?? {})).toMatch(/batch contained a blocked tool call/);
    expect(blockedText(replies[1] ?? {})).toMatch(/denied by tools\.rm_rf/);
    expect(replies[2]).toMatchObject({ error: { code: -32600 } });
    expect(await h.received()).toEqual([]);
  });
});

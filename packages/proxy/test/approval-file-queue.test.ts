import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { answer, fileApprover, listPending } from '../src/approval/file-queue.js';
import { FirewallConfigSchema } from '../src/config/schema.js';

const dir = (): string => mkdtempSync(join(tmpdir(), 'mcpfw-approvals-'));
const call = { server: 'mail', tool: 'send_email', args: { to: 'a@b.example', body: 'hi' } };
const fast = { pollMs: 5 };
const until = async (cond: () => boolean): Promise<void> => {
  for (let i = 0; i < 400 && !cond(); i++) await new Promise((r) => setTimeout(r, 5));
};

describe('file approval queue (out of band)', () => {
  it('waits for an approve, then removes its files', async () => {
    const d = dir();
    const pending = fileApprover(d, fast)(
      { call, reason: 'needs approval' },
      new AbortController().signal,
    );
    await until(() => listPending(d).length === 1);
    const [p] = listPending(d);
    expect(p).toMatchObject({ server: 'mail', tool: 'send_email', reason: 'needs approval' });
    answer(d, p?.id ?? '', true, 'tester');
    expect(await pending).toBe(true);
    expect(listPending(d)).toEqual([]);
    expect(readdirSync(join(d, 'decisions'))).toEqual([]);
  });

  it('a deny denies', async () => {
    const d = dir();
    const pending = fileApprover(d, fast)({ call, reason: 'r' }, new AbortController().signal);
    await until(() => listPending(d).length === 1);
    answer(d, listPending(d)[0]?.id ?? '', false);
    expect(await pending).toBe(false);
  });

  it('a malformed decision file denies', async () => {
    const d = dir();
    const pending = fileApprover(d, fast)({ call, reason: 'r' }, new AbortController().signal);
    await until(() => listPending(d).length === 1);
    writeFileSync(
      join(d, 'decisions', `${listPending(d)[0]?.id ?? ''}.json`),
      '{"approved":"yes"}',
    );
    expect(await pending).toBe(false);
  });

  it('an abort (timeout or cancel) denies and cleans up', async () => {
    const d = dir();
    const ctl = new AbortController();
    const pending = fileApprover(d, fast)({ call, reason: 'r' }, ctl.signal);
    await until(() => listPending(d).length === 1);
    ctl.abort();
    expect(await pending).toBe(false);
    expect(listPending(d)).toEqual([]);
  });

  it('redacts secrets in the arguments it writes to disk', async () => {
    const d = dir();
    const key = 'ghp_' + 'A'.repeat(36);
    const ctl = new AbortController();
    const pending = fileApprover(d, fast)(
      { call: { ...call, args: { body: `key ${key}` } }, reason: 'r' },
      ctl.signal,
    );
    await until(() => listPending(d).length === 1);
    const file = readdirSync(join(d, 'pending'))[0] ?? '';
    expect(readFileSync(join(d, 'pending', file), 'utf8')).not.toContain(key);
    ctl.abort();
    await pending;
  });

  it('refuses ids that are not uuids (no path traversal) and unknown ids', () => {
    const d = dir();
    expect(() => {
      answer(d, '../../etc/passwd', true);
    }).toThrow(/not an approval id/);
    expect(() => {
      answer(d, '00000000-0000-4000-8000-000000000000', true);
    }).toThrow(/no pending/);
    expect(existsSync(join(d, 'decisions'))).toBe(false);
  });

  it('config: approval is off by default (deny), and file mode takes a dir and timeout', () => {
    const base = { version: 1, servers: { s: { command: 'x' } } };
    expect(FirewallConfigSchema.parse(base).approval).toEqual({
      mode: 'off',
      dir: './data/approvals',
      timeout_ms: 120_000,
    });
    expect(
      FirewallConfigSchema.parse({ ...base, approval: { mode: 'file', timeout_ms: 30_000 } })
        .approval,
    ).toMatchObject({ mode: 'file', timeout_ms: 30_000 });
    expect(() => FirewallConfigSchema.parse({ ...base, approval: { mode: 'tty' } })).toThrow();
  });
});

import { describe, expect, it } from 'vitest';
import { Router } from '../src/protocol/router.js';

describe('Router', () => {
  it('matches a response to the request from the other side', () => {
    const r = new Router(() => 100);
    r.trackRequest('client', 1, 'tools/list');
    expect(r.resolveResponse('server', 1)).toMatchObject({
      from: 'client',
      method: 'tools/list',
      sentAt: 100,
    });
    expect(r.resolveResponse('server', 1)).toBeUndefined();
  });

  it('keeps client and server ids in separate namespaces', () => {
    const r = new Router();
    r.trackRequest('client', 1, 'tools/call');
    r.trackRequest('server', 1, 'roots/list');
    expect(r.resolveResponse('client', 1)?.method).toBe('roots/list');
    expect(r.resolveResponse('server', 1)?.method).toBe('tools/call');
  });

  it('treats 1 and "1" as different ids', () => {
    const r = new Router();
    r.trackRequest('client', 1, 'a');
    r.trackRequest('client', '1', 'b');
    expect(r.resolveResponse('server', '1')?.method).toBe('b');
    expect(r.resolveResponse('server', 1)?.method).toBe('a');
  });

  it('marks a cancelled request but keeps it pending', () => {
    const r = new Router();
    r.trackRequest('client', 'x', 'tools/call');
    expect(r.cancel('client', 'x')?.cancelled).toBe(true);
    expect(r.cancel('server', 'x')).toBeUndefined(); // a side can only cancel its own requests
    expect(r.resolveResponse('server', 'x')?.cancelled).toBe(true);
  });

  it('finds the request a progress notification belongs to, until it completes', () => {
    const r = new Router();
    r.trackRequest('client', 9, 'tools/call', { progressToken: 'tok', tool: 'echo' });
    expect(r.progressFor('server', 'tok')).toMatchObject({ id: 9, tool: 'echo' });
    expect(r.progressFor('client', 'tok')).toBeUndefined();
    r.resolveResponse('server', 9);
    expect(r.progressFor('server', 'tok')).toBeUndefined();
  });

  it('reports a reused in-flight id', () => {
    const r = new Router();
    r.trackRequest('client', 1, 'a');
    expect(r.trackRequest('client', 1, 'b')?.method).toBe('a');
    expect(r.inFlight('client').map((p) => p.method)).toEqual(['b']);
  });
});

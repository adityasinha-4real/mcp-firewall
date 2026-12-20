import { describe, expect, it } from 'vitest';
import { classifyLine, errorResponse, progressTokenOf } from '../src/protocol/schemas.js';

describe('classifyLine', () => {
  it.each([
    ['request', '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'],
    ['request', '{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"x"}}'],
    ['notification', '{"jsonrpc":"2.0","method":"notifications/initialized"}'],
    ['result', '{"jsonrpc":"2.0","id":1,"result":{}}'],
    ['error', '{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope"}}'],
    ['error', '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}'],
  ])('classifies a %s', (kind, line) => {
    const c = classifyLine(line);
    expect(c.ok && c.messages.map((m) => m.kind)).toEqual([kind]);
  });

  it('keeps unknown fields', () => {
    const c = classifyLine('{"jsonrpc":"2.0","id":1,"method":"x","params":{},"x-extra":{"a":1}}');
    expect(c.ok && c.messages[0]?.message).toMatchObject({ 'x-extra': { a: 1 } });
  });

  it('reports a parse error with a null id', () => {
    expect(classifyLine('{"jsonrpc":')).toMatchObject({ ok: false, code: -32700, id: null });
  });

  it.each([
    ['a wrong version', '{"jsonrpc":"1.0","id":7,"method":"x"}', 7],
    ['a null request id', '{"jsonrpc":"2.0","id":null,"method":"x"}', null],
    ['a fractional id', '{"jsonrpc":"2.0","id":1.5,"method":"x"}', null],
    ['an empty method', '{"jsonrpc":"2.0","id":"q","method":""}', 'q'],
    ['a non-object result', '{"jsonrpc":"2.0","id":3,"result":"text"}', 3],
    [
      'both result and error',
      '{"jsonrpc":"2.0","id":3,"result":{},"error":{"code":1,"message":"m"}}',
      3,
    ],
    ['a bare value', '42', null],
    ['an object with no JSON-RPC keys', '{"hello":"world"}', null],
  ])('rejects %s as an invalid request, keeping the id if readable', (_name, line, id) => {
    expect(classifyLine(line)).toMatchObject({ ok: false, code: -32600, id });
  });

  it('accepts a legacy batch only if every element is valid', () => {
    const good = classifyLine(
      '[{"jsonrpc":"2.0","id":1,"method":"a"},{"jsonrpc":"2.0","method":"notifications/x"}]',
    );
    expect(good.ok && good.batch && good.messages.map((m) => m.kind)).toEqual([
      'request',
      'notification',
    ]);
    expect(classifyLine('[{"jsonrpc":"2.0","id":1,"method":"a"},{"bad":1}]').ok).toBe(false);
    expect(classifyLine('[]').ok).toBe(false);
  });
});

describe('helpers', () => {
  it('reads a progress token from params._meta', () => {
    const c = classifyLine(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"progressToken":"p1"}}}',
    );
    if (!c.ok || c.messages[0]?.kind !== 'request') throw new Error('expected a request');
    expect(progressTokenOf(c.messages[0].message)).toBe('p1');
  });

  it('builds a valid error response', () => {
    expect(JSON.parse(errorResponse(5, -32600, 'bad'))).toEqual({
      jsonrpc: '2.0',
      id: 5,
      error: { code: -32600, message: 'bad' },
    });
  });
});

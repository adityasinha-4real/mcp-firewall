import { PassThrough } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { HttpUpstream } from '../src/transport/http.js';
import {
  bodyDerivedHeaders,
  encodeHeaderValue,
  headerParams,
} from '../src/transport/mcp-headers.js';

const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' };
const modern = (method: string, params: Record<string, unknown> = {}, id: unknown = 1) => ({
  jsonrpc: '2.0',
  id,
  method,
  params: { ...params, _meta: META },
});

describe('bodyDerivedHeaders (2026-07-28 Streamable HTTP)', () => {
  it('mirrors the version and method of a modern request', () => {
    expect(bodyDerivedHeaders(modern('tools/list'))).toEqual({
      'mcp-protocol-version': '2026-07-28',
      'mcp-method': 'tools/list',
    });
  });

  it.each([
    ['tools/call', { name: 'echo' }, 'echo'],
    ['prompts/get', { name: 'greet' }, 'greet'],
    ['resources/read', { uri: 'note://hello' }, 'note://hello'],
    ['tasks/get', { taskId: 't-1' }, 't-1'],
  ])('%s carries Mcp-Name', (method, params, name) => {
    expect(bodyDerivedHeaders(modern(method, params))['mcp-name']).toBe(name);
  });

  it('adds nothing to legacy messages, notifications or responses', () => {
    expect(bodyDerivedHeaders({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).toEqual({});
    expect(
      bodyDerivedHeaders({
        jsonrpc: '2.0',
        method: 'notifications/cancelled',
        params: { _meta: META },
      }),
    ).toEqual({});
    expect(bodyDerivedHeaders({ jsonrpc: '2.0', id: 1, result: {} })).toEqual({});
    expect(bodyDerivedHeaders('nope')).toEqual({});
  });

  it('does not take Mcp-Name from an inherited property', () => {
    expect(bodyDerivedHeaders(modern('constructor', { name: 'x' }))['mcp-name']).toBeUndefined();
  });

  it('base64-wraps values that are not plain-ASCII field values', () => {
    expect(encodeHeaderValue('plain-name_1')).toBe('plain-name_1');
    expect(encodeHeaderValue('café')).toBe(`=?base64?${Buffer.from('café').toString('base64')}?=`);
    expect(encodeHeaderValue(' padded')).toMatch(/^=\?base64\?/u);
    expect(encodeHeaderValue('')).toBe('=?base64??=');
    expect(encodeHeaderValue('a\r\nX-Evil: 1')).toMatch(/^=\?base64\?[A-Za-z0-9+/=]+\?=$/u);
    expect(encodeHeaderValue('=?base64?abc?=')).toMatch(/^=\?base64\?/u);
  });

  it('emits Mcp-Param-* for x-mcp-header arguments, nested too, and skips non-primitives', () => {
    const schema = {
      type: 'object',
      properties: {
        region: { type: 'string', 'x-mcp-header': 'Region' },
        limit: { type: 'integer', 'x-mcp-header': 'Limit' },
        opts: { type: 'object', properties: { dry: { type: 'boolean', 'x-mcp-header': 'Dry' } } },
        tags: { type: 'array', 'x-mcp-header': 'Tags' },
        bad: { type: 'string', 'x-mcp-header': 'bad name!' },
      },
    };
    const decls = headerParams(schema);
    expect(decls.map((d) => d.header)).toEqual(['Region', 'Limit', 'Dry', 'Tags']);
    const h = bodyDerivedHeaders(
      modern('tools/call', {
        name: 'deploy',
        arguments: { region: 'eu-west', limit: 5, opts: { dry: true }, tags: ['a'] },
      }),
      (tool) => (tool === 'deploy' ? decls : []),
    );
    expect(h).toMatchObject({
      'mcp-param-region': 'eu-west',
      'mcp-param-limit': '5',
      'mcp-param-dry': 'true',
    });
    expect(h['mcp-param-tags']).toBeUndefined();
  });
});

describe('HttpUpstream sends the body-derived headers', () => {
  it('on a modern request, learning x-mcp-header declarations from tools/list', async () => {
    const seen: Record<string, string>[] = [];
    const fakeFetch: typeof fetch = (_url, init) => {
      seen.push(Object.fromEntries(new Headers(init?.headers).entries()));
      const body = JSON.parse(typeof init?.body === 'string' ? init.body : '{}') as {
        id: number;
        method: string;
      };
      const result =
        body.method === 'tools/list'
          ? {
              tools: [
                {
                  name: 'deploy',
                  inputSchema: {
                    type: 'object',
                    properties: { region: { type: 'string', 'x-mcp-header': 'Region' } },
                  },
                },
              ],
            }
          : { content: [] };
      return Promise.resolve(
        new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }), {
          headers: { 'content-type': 'application/json' },
        }),
      );
    };
    const up = new HttpUpstream({ url: 'http://127.0.0.1:1/mcp', fetch: fakeFetch });
    const lines: string[] = [];
    const sink = new PassThrough();
    up.input.pipe(sink);
    sink.on('data', (c: Buffer) => lines.push(c.toString()));
    const send = async (m: unknown, n: number) => {
      up.output.write(`${JSON.stringify(m)}\n`);
      while (lines.join('').split('\n').length <= n) await new Promise((r) => setTimeout(r, 5));
    };
    await send(modern('tools/list', {}, 1), 1);
    await send(modern('tools/call', { name: 'deploy', arguments: { region: 'eu' } }, 2), 2);
    expect(seen[0]).toMatchObject({
      'mcp-method': 'tools/list',
      'mcp-protocol-version': '2026-07-28',
    });
    expect(seen[1]).toMatchObject({
      'mcp-method': 'tools/call',
      'mcp-name': 'deploy',
      'mcp-param-region': 'eu',
    });
    await up.close();
  });
});

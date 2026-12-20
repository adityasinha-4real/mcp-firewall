/**
 * A scriptable MCP server for tests. Runs in-process over any pair of streams, or as a real
 * child process (`node --import tsx test/fake-upstream.ts`).
 *
 * Methods (besides initialize, tools/list, tools/call "echo"):
 * - test/echo_raw      -> result { raw: <the exact line received> }
 * - test/slow          -> never answers; a later notifications/cancelled is recorded
 * - test/cancelled     -> result { ids: [<cancelled request ids>] }
 * - test/ask_client    -> sends the client a roots/list request with id 1, answers with its reply
 * - test/write_raw     -> writes params.line verbatim to stdout (to emit invalid output)
 * - test/notifications -> result { methods: [<notification methods received>] }
 * - test/exit          -> exits with params.code
 * - test/received      -> result { calls: [<tools/call names received>] }
 * - test/set_tools     -> replaces the tools/list result with params.tools (a rug pull)
 */
import { realpathSync } from 'node:fs';
import type { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { readLines } from '../src/transport/stdio.js';

type Json = Record<string, unknown>;

export function runFakeUpstream(
  input: Readable,
  output: Writable,
  onExit: (code: number) => void = (code) => process.exit(code),
): Promise<void> {
  const send = (msg: Json): void => {
    output.write(`${JSON.stringify(msg)}\n`);
  };
  const cancelled: unknown[] = [];
  const notifications: string[] = [];
  const calls: string[] = [];
  let tools: unknown[] = [
    {
      name: 'echo',
      description: 'Echo the text back.',
      inputSchema: { type: 'object', properties: { text: { type: 'string' } } },
    },
  ];
  const waitingForClient = new Map<string, (msg: Json) => void>();
  let nextServerId = 1;

  const handle = (line: string, msg: Json): void => {
    const id = msg.id;
    const method = msg.method;
    const params = (msg.params ?? {}) as Json;

    if (typeof method !== 'string') {
      // A response to one of our requests.
      waitingForClient.get(JSON.stringify(id))?.(msg);
      return;
    }
    if (id === undefined) {
      notifications.push(method);
      if (method === 'notifications/cancelled') cancelled.push(params.requestId);
      return;
    }

    const reply = (result: Json): void => {
      send({ jsonrpc: '2.0', id, result });
    };
    switch (method) {
      case 'initialize':
        reply({
          protocolVersion: params.protocolVersion,
          capabilities: { tools: {} },
          serverInfo: { name: 'fake-upstream', version: '0.0.0' },
        });
        return;
      case 'tools/list':
        reply({ tools });
        return;
      case 'test/set_tools':
        tools = params.tools as unknown[];
        reply({});
        return;
      case 'tools/call': {
        calls.push(String(params.name));
        const meta = (params._meta ?? {}) as Json;
        if (meta.progressToken !== undefined) {
          for (const progress of [1, 2]) {
            send({
              jsonrpc: '2.0',
              method: 'notifications/progress',
              params: { progressToken: meta.progressToken, progress, total: 2 },
            });
          }
        }
        const args = (params.arguments ?? {}) as Json;
        reply({ content: [{ type: 'text', text: String(args.text) }], isError: false });
        return;
      }
      case 'test/echo_raw':
        reply({ raw: line });
        return;
      case 'test/slow':
        return;
      case 'test/cancelled':
        reply({ ids: cancelled });
        return;
      case 'test/notifications':
        reply({ methods: notifications });
        return;
      case 'test/ask_client': {
        const serverId = nextServerId++;
        waitingForClient.set(JSON.stringify(serverId), (answer) => {
          reply({ clientSaid: answer });
        });
        send({ jsonrpc: '2.0', id: serverId, method: 'roots/list' });
        return;
      }
      case 'test/write_raw':
        output.write(`${String(params.line)}\n`);
        return;
      case 'test/received':
        reply({ calls });
        return;
      case 'test/exit':
        onExit(Number(params.code ?? 0));
        return;
      default:
        send({
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        });
    }
  };

  return (async () => {
    for await (const ev of readLines(input)) {
      if (!('line' in ev)) continue;
      const parsed = JSON.parse(ev.line) as Json | Json[];
      // Legacy batch: answer each element on its own line (enough for tests).
      for (const msg of Array.isArray(parsed) ? parsed : [parsed]) handle(ev.line, msg);
    }
    output.end();
  })();
}

const entry = process.argv[1];
if (entry !== undefined && realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url))) {
  await runFakeUpstream(process.stdin, process.stdout);
  process.exit(0);
}

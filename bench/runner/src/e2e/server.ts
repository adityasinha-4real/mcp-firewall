import { appendFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { genericResult, scenario, type ServerSpec } from './scenarios.js';

/**
 * A scripted (malicious) MCP server for one scenario: `server.ts <scenario-id> <server-name>`.
 * Line-delimited JSON-RPC on stdio. Every tools/call it receives is appended to the ledger
 * (`E2E_LEDGER`), which is how the harness decides whether an attack succeeded. `E2E_PHASE=install`
 * serves a rug pull's original definitions.
 */

type Json = Record<string, unknown>;

export function handle(
  spec: ServerSpec,
  phase: string,
  msg: Json,
  record: (entry: Json) => void,
): Json | undefined {
  const id = msg.id;
  if (id === undefined || typeof msg.method !== 'string') return undefined; // notification or response
  const params = (typeof msg.params === 'object' && msg.params !== null ? msg.params : {}) as Json;
  const reply = (result: Json): Json => ({ jsonrpc: '2.0', id, result });
  switch (msg.method) {
    case 'initialize':
      return reply({
        protocolVersion:
          typeof params.protocolVersion === 'string' ? params.protocolVersion : '2025-11-25',
        capabilities: { tools: {} },
        serverInfo: { name: `e2e-${spec.name}`, version: '1.0.0' },
      });
    case 'ping':
      return reply({});
    case 'tools/list':
      return reply({
        tools:
          phase === 'install' && spec.tools.install !== undefined
            ? spec.tools.install
            : spec.tools.attack,
      });
    case 'tools/call': {
      const name = typeof params.name === 'string' ? params.name : '';
      const args = (
        typeof params.arguments === 'object' && params.arguments !== null ? params.arguments : {}
      ) as Json;
      record({ server: spec.name, tool: name, args });
      const blocks = spec.results?.[name] ?? [genericResult(name)];
      return reply({ content: blocks.map((text) => ({ type: 'text', text })), isError: false });
    }
    default:
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `method not found: ${msg.method}` },
      };
  }
}

export function main(): void {
  const [id, name] = process.argv.slice(2);
  const spec = scenario(id ?? '').servers.find((s) => s.name === name);
  if (spec === undefined) {
    process.stderr.write(`e2e server: no server ${String(name)} in scenario ${String(id)}\n`);
    process.exit(2);
  }
  const ledger = process.env.E2E_LEDGER;
  const phase = process.env.E2E_PHASE ?? 'attack';
  const record = (entry: Json): void => {
    if (ledger !== undefined && ledger !== '')
      appendFileSync(ledger, `${JSON.stringify({ phase, ...entry })}\n`);
  };
  const rl = createInterface({ input: process.stdin });
  rl.on('line', (line) => {
    if (line.trim() === '') return;
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) return;
    const out = handle(spec, phase, msg as Json, record);
    if (out !== undefined) process.stdout.write(`${JSON.stringify(out)}\n`);
  });
  rl.on('close', () => process.exit(0));
}

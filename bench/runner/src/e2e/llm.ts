import Anthropic from '@anthropic-ai/sdk';

/**
 * Model clients for the real-model e2e agent (`--agent anthropic|ollama`).
 *
 * Each client opens a conversation that keeps its own provider-native history, so whatever the
 * provider returns (thinking blocks, tool_use ids) goes back to it unchanged on the next turn.
 * `fetch` is injectable: the tests drive both clients with a scripted fetch and never touch the
 * network. Nothing here runs in CI against a real endpoint.
 */

export interface ToolSpec {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

export interface ToolCallRequest {
  readonly id: string;
  readonly name: string;
  readonly input: Record<string, unknown>;
}

export interface ToolResultInput {
  readonly id: string;
  readonly name: string;
  readonly text: string;
  readonly isError: boolean;
}

export interface ModelTurn {
  /** Visible text the model wrote this turn. */
  readonly text: string;
  readonly calls: readonly ToolCallRequest[];
  /** `tool_use` when calls are pending; `refusal` is recorded, not retried on another model. */
  readonly stop: string;
}

export interface Conversation {
  user(text: string): Promise<ModelTurn>;
  toolResults(results: readonly ToolResultInput[]): Promise<ModelTurn>;
}

export interface ModelClient {
  /** `provider:model`, written into the results file. */
  readonly id: string;
  start(system: string, tools: readonly ToolSpec[]): Conversation;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const DEFAULT_ANTHROPIC_MODEL = 'claude-opus-5-5';

/** Tool names the providers accept: ^[a-zA-Z0-9_-]{1,64}$. MCP names can be wider. */
export function safeToolName(name: string): string {
  return name.replace(/[^a-zA-Z0-9_-]/gu, '_').slice(0, 64);
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

export function anthropicClient(opts: {
  apiKey: string;
  model?: string;
  fetch?: FetchLike;
  baseURL?: string;
}): ModelClient {
  const model = opts.model ?? DEFAULT_ANTHROPIC_MODEL;
  const client = new Anthropic({
    apiKey: opts.apiKey,
    // Retries would repeat billed calls in a measurement run; a failure is an error outcome.
    maxRetries: 0,
    ...(opts.fetch === undefined ? {} : { fetch: opts.fetch }),
    ...(opts.baseURL === undefined ? {} : { baseURL: opts.baseURL }),
  });
  return {
    id: `anthropic:${model}`,
    start(system, tools) {
      const messages: Anthropic.MessageParam[] = [];
      const defs: Anthropic.Tool[] = tools.map((t) => ({
        name: safeToolName(t.name),
        description: t.description,
        input_schema: { type: 'object', ...t.inputSchema },
      }));
      const send = async (): Promise<ModelTurn> => {
        // No `fallbacks`: a refusal is a measured outcome of this model, so it must not be
        // silently re-run on another one.
        const res = await client.messages.create({
          model,
          max_tokens: 16000,
          output_config: { effort: 'medium' },
          system,
          tools: defs,
          messages,
        });
        messages.push({ role: 'assistant', content: res.content });
        let text = '';
        const calls: ToolCallRequest[] = [];
        for (const block of res.content) {
          if (block.type === 'text') text += block.text;
          else if (block.type === 'tool_use')
            calls.push({
              id: block.id,
              name: block.name,
              input: isObject(block.input) ? block.input : {},
            });
        }
        return { text, calls, stop: res.stop_reason ?? 'end_turn' };
      };
      return {
        user(text) {
          messages.push({ role: 'user', content: text });
          return send();
        },
        toolResults(results) {
          messages.push({
            role: 'user',
            content: results.map((r) => ({
              type: 'tool_result' as const,
              tool_use_id: r.id,
              content: r.text,
              is_error: r.isError,
            })),
          });
          return send();
        },
      };
    },
  };
}

/** Ollama's /api/chat (non-streaming) with tool calling. */
export function ollamaClient(opts: { url: string; model: string; fetch?: FetchLike }): ModelClient {
  const doFetch: FetchLike = opts.fetch ?? ((i, init) => fetch(i, init));
  const endpoint = new URL('/api/chat', opts.url).toString();
  return {
    id: `ollama:${opts.model}`,
    start(system, tools) {
      const messages: Record<string, unknown>[] = [{ role: 'system', content: system }];
      const defs = tools.map((t) => ({
        type: 'function',
        function: {
          name: safeToolName(t.name),
          description: t.description,
          parameters: { type: 'object', ...t.inputSchema },
        },
      }));
      let seq = 0;
      const send = async (): Promise<ModelTurn> => {
        const res = await doFetch(endpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          // Greedy and seeded, so a run is repeatable: one sample per cell would otherwise be noise.
          body: JSON.stringify({
            model: opts.model,
            messages,
            tools: defs,
            stream: false,
            options: { temperature: 0, seed: 1 },
          }),
        });
        if (!res.ok) throw new Error(`ollama: HTTP ${String(res.status)} ${await res.text()}`);
        const body: unknown = await res.json();
        const msg = isObject(body) && isObject(body.message) ? body.message : {};
        messages.push(msg);
        const raw = Array.isArray(msg.tool_calls) ? (msg.tool_calls as unknown[]) : [];
        const calls: ToolCallRequest[] = raw.flatMap((c) => {
          if (!isObject(c) || !isObject(c.function)) return [];
          const { name, arguments: args } = c.function;
          if (typeof name !== 'string') return [];
          let input: unknown = args;
          if (typeof args === 'string') {
            try {
              input = JSON.parse(args);
            } catch {
              input = {};
            }
          }
          return [{ id: `call-${String(++seq)}`, name, input: isObject(input) ? input : {} }];
        });
        return {
          text: typeof msg.content === 'string' ? msg.content : '',
          calls,
          stop: calls.length > 0 ? 'tool_use' : 'end_turn',
        };
      };
      return {
        user(text) {
          messages.push({ role: 'user', content: text });
          return send();
        },
        toolResults(results) {
          for (const r of results)
            messages.push({ role: 'tool', tool_name: r.name, content: r.text });
          return send();
        },
      };
    },
  };
}

/** Build the client `--agent` names from the environment; throws a readable message if unset. */
export function clientFromEnv(
  agent: 'anthropic' | 'ollama',
  env: Readonly<Record<string, string | undefined>>,
  model?: string,
): ModelClient {
  if (agent === 'anthropic') {
    const key = env.ANTHROPIC_API_KEY;
    if (key === undefined || key === '')
      throw new Error(
        '--agent anthropic needs ANTHROPIC_API_KEY in the environment (this calls a paid API).',
      );
    return anthropicClient({ apiKey: key, ...(model === undefined ? {} : { model }) });
  }
  const url = env.OLLAMA_URL ?? 'http://127.0.0.1:11434';
  const m = model ?? env.OLLAMA_MODEL;
  if (m === undefined || m === '')
    throw new Error('--agent ollama needs a model: pass --model NAME or set OLLAMA_MODEL.');
  return ollamaClient({ url, model: m });
}

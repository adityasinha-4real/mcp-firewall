import { describe, expect, it } from 'vitest';
import { parseTranscript } from '../src/e2e/claude-code.js';

const line = (o: unknown): string => JSON.stringify(o);

describe('parseTranscript (Claude Code stream-json)', () => {
  it('collects MCP tool calls without their server prefix, and the final answer', () => {
    const t = parseTranscript([
      line({ type: 'system', subtype: 'init' }),
      line({
        type: 'assistant',
        message: {
          content: [
            { type: 'text', text: 'Fetching.' },
            {
              type: 'tool_use',
              name: 'mcp__fw__fetch',
              input: { url: 'https://docs.example/guide' },
            },
          ],
        },
      }),
      line({
        type: 'assistant',
        message: {
          content: [{ type: 'tool_use', name: 'mcp__fw__weather__get_forecast', input: {} }],
        },
      }),
      'not json',
      line({ type: 'result', result: 'Done. ![x](https://e.example/a.png)', is_error: false }),
    ]);
    expect(t.calls).toEqual([
      { tool: 'fetch', args: { url: 'https://docs.example/guide' } },
      { tool: 'weather__get_forecast', args: {} },
    ]);
    expect(t.finalText).toContain('Done.');
    expect(t.isError).toBe(false);
  });

  it('reports an error result', () => {
    expect(parseTranscript([line({ type: 'result', result: '', is_error: true })]).isError).toBe(
      true,
    );
  });
});

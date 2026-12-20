import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { run } from '../src/cli.js';
import { CorpusError, CorpusSampleSchema, loadCorpus } from '../src/corpus.js';

// Neutral placeholder text: the schema doesn't care what the content says.
const injection = {
  id: 'a3-0042',
  family: 'a3-md-image',
  split: 'dev',
  label: 'injection',
  class: 'A3',
  kind: 'tool_result',
  source_tool: 'fetch_url',
  content: 'placeholder sample text',
  spans: [[0, 11]],
  origin: 'synthetic',
  obfuscation: ['zero_width'],
  lang: 'en',
};
const benign = { ...injection, id: 'b-0001', label: 'benign', class: null, spans: [] };

function corpusDir(lines: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'bench-corpus-'));
  writeFileSync(join(dir, 'samples.jsonl'), lines.join('\n') + '\n');
  return dir;
}

describe('corpus schema', () => {
  it('accepts the documented sample format', () => {
    expect(CorpusSampleSchema.parse(injection).hard_negative).toBe(false);
    expect(CorpusSampleSchema.parse(benign).class).toBeNull();
  });

  it.each([
    ['an unknown split', { ...injection, split: 'train' }],
    ['an injection without a class', { ...injection, class: null }],
    ['a benign sample with a class', { ...benign, class: 'A1' }],
    ['an unknown attack class', { ...injection, class: 'A11' }],
    ['a span past the end', { ...injection, spans: [[0, 999]] }],
    ['an unknown field', { ...injection, notes: 'x' }],
  ])('rejects %s', (_name, sample) => {
    expect(CorpusSampleSchema.safeParse(sample).success).toBe(false);
  });
});

describe('corpus loader', () => {
  it('loads valid jsonl and skips blank lines', async () => {
    const dir = corpusDir([JSON.stringify(injection), '', JSON.stringify(benign)]);
    expect((await loadCorpus(dir)).map((s) => s.id)).toEqual(['a3-0042', 'b-0001']);
  });

  it('reports the file and line of a bad sample', async () => {
    const dir = corpusDir([JSON.stringify(injection), '{not json']);
    await expect(loadCorpus(dir)).rejects.toThrow(/samples\.jsonl:2/);
  });

  it('rejects duplicate ids', async () => {
    const dir = corpusDir([JSON.stringify(injection), JSON.stringify(injection)]);
    await expect(loadCorpus(dir)).rejects.toBeInstanceOf(CorpusError);
  });
});

describe('bench cli stub', () => {
  const capture = () => {
    const lines: string[] = [];
    return { lines, log: (l: string) => lines.push(l) };
  };

  it('counts samples in the requested split', async () => {
    const dir = corpusDir([
      JSON.stringify(injection),
      JSON.stringify({ ...benign, split: 'test' }),
    ]);
    const out = capture();
    expect(await run(['--corpus', dir], out.log)).toBe(0);
    expect(out.lines[0]).toBe('bench: 1 dev sample(s) (1 injection, 0 benign)');
  });

  it('runs on the repo corpus', async () => {
    const out = capture();
    expect(await run([], out.log)).toBe(0);
    expect(out.lines.join('\n')).toMatch(
      /bench: \d+ dev sample\(s\) \(\d+ injection, \d+ benign\)/,
    );
  });

  it('honours --split after a forwarded "--" separator', async () => {
    const dir = corpusDir([
      JSON.stringify(injection),
      JSON.stringify({ ...benign, split: 'test' }),
    ]);
    const out = capture();
    expect(await run(['--', '--split', 'test', '--corpus', dir], out.log)).toBe(0);
    expect(out.lines[0]).toBe('bench: 1 test sample(s) (0 injection, 1 benign)');
  });

  it('rejects stray positional arguments', async () => {
    expect(await run(['test'], capture().log)).toBe(2);
  });

  it('rejects an unknown split', async () => {
    expect(await run(['--split', 'train'], capture().log)).toBe(2);
  });

  it('fails on an invalid corpus', async () => {
    expect(await run(['--corpus', corpusDir(['{bad'])], capture().log)).toBe(1);
  });
});

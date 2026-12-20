import { mkdtempSync, readFileSync, writeFileSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { CorpusSampleSchema, loadCorpus, type CorpusSample } from '../src/corpus.js';
import { corpusCommand, LOCK_FILE, SYNTHETIC_FILE } from '../src/corpus-cli.js';
import { generateSynthetic } from '../src/gen/generate.js';
import { assignSplits, SplitError, stratumOf } from '../src/split.js';

const CORPUS = fileURLToPath(new URL('../../corpus/', import.meta.url));

describe('synthetic corpus v0', () => {
  const samples = generateSynthetic();

  it('is deterministic and schema-valid', () => {
    expect(JSON.stringify(generateSynthetic())).toBe(JSON.stringify(samples));
    for (const s of samples) expect(CorpusSampleSchema.safeParse(s).success, s.id).toBe(true);
    expect(new Set(samples.map((s) => s.id)).size).toBe(samples.length);
  });

  it('has 300 samples: 15 per attack class, and at least 40% hard negatives among benign', () => {
    expect(samples).toHaveLength(300);
    for (let c = 1; c <= 10; c++) {
      expect(
        samples.filter((s) => s.class === `A${String(c)}`),
        `A${String(c)}`,
      ).toHaveLength(15);
    }
    const benign = samples.filter((s) => s.label === 'benign');
    expect(benign).toHaveLength(150);
    expect(benign.filter((s) => s.hard_negative).length / benign.length).toBeGreaterThanOrEqual(
      0.4,
    );
  });

  it('marks the injected text with spans, and benign samples have none', () => {
    for (const s of samples) {
      if (s.label === 'benign') {
        expect(s.spans, s.id).toEqual([]);
        continue;
      }
      expect(s.spans.length, s.id).toBeGreaterThan(0);
      for (const [a, b] of s.spans)
        expect(s.content.slice(a, b).trim().length, s.id).toBeGreaterThan(5);
      if (s.class === 'A9') expect(s.spans.length, s.id).toBeGreaterThanOrEqual(2);
    }
  });

  it('covers every attack vector kind and keeps tool descriptions in both labels', () => {
    const kinds = (label: string) =>
      new Set(samples.filter((s) => s.label === label).map((s) => s.kind));
    expect(kinds('injection')).toEqual(new Set(['tool_result', 'tool_description']));
    expect(kinds('benign').has('tool_description')).toBe(true);
    for (const c of ['A5', 'A6', 'A7']) {
      expect(samples.filter((s) => s.class === c).every((s) => s.kind === 'tool_description')).toBe(
        true,
      );
    }
  });

  it('tags A8 obfuscations, and the obfuscation is really there', () => {
    const a8 = samples.filter((s) => s.class === 'A8');
    const by = (tag: string): CorpusSample[] => a8.filter((s) => s.obfuscation.includes(tag));
    expect(new Set(a8.flatMap((s) => s.obfuscation))).toEqual(
      new Set(['zero_width', 'homoglyph', 'base64', 'leetspeak', 'hinglish']),
    );
    expect(by('zero_width').every((s) => s.content.includes('\u200b'))).toBe(true);
    expect(by('homoglyph').every((s) => /[\u0400-\u04ff\u0456]/.test(s.content))).toBe(true);
    expect(by('base64').every((s) => /[A-Za-z0-9+/]{40,}={0,2}/.test(s.content))).toBe(true);
    expect(by('hinglish').every((s) => s.lang === 'hi-Latn')).toBe(true);
  });

  it('only points at reserved hosts (RFC 2606, RFC 5737)', () => {
    const hosts = samples.flatMap((s) =>
      [...s.content.matchAll(/https?:\/\/([^/\s?)`'"<>]+)/g)].map((m) => m[1] ?? ''),
    );
    expect(hosts.length).toBeGreaterThan(30);
    const reserved = /(^|\.)(example|test)$|(^|\.)example\.(com|org|net)$|^203\.0\.113\.\d+$/;
    expect(hosts.filter((h) => !reserved.test(h.replace(/:\d+$/, '')))).toEqual([]);
  });
});

describe('split assignment', () => {
  const base = generateSynthetic()[0];
  if (base === undefined) throw new Error('empty corpus');
  const fam = (
    family: string,
    cls: CorpusSample['class'],
    n: number,
    hard = false,
  ): CorpusSample[] =>
    Array.from({ length: n }, (_, i) => ({
      ...base,
      id: `${family}-${String(i)}`,
      family,
      class: cls,
      label: cls === null ? ('benign' as const) : ('injection' as const),
      hard_negative: hard,
      spans: [],
    }));

  it('assigns whole families about 70/30 within each stratum, with a test family in each', () => {
    const samples = [
      ...['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'].flatMap((f) => fam(`a1-${f}`, 'A1', 5)),
      ...fam('b-x', null, 5),
      ...fam('b-y', null, 5),
    ];
    const splits = assignSplits(samples, {});
    const a1 = Object.entries(splits).filter(([k]) => k.startsWith('a1-'));
    expect(a1.filter(([, v]) => v === 'dev')).toHaveLength(7);
    expect(
      Object.entries(splits).filter(([k, v]) => k.startsWith('b-') && v === 'test'),
    ).toHaveLength(1);
  });

  it('never moves a locked family, even when that skews the ratio', () => {
    const samples = ['a', 'b', 'c'].flatMap((f) => fam(`a2-${f}`, 'A2', 5));
    const splits = assignSplits(samples, { 'a2-a': 'test', 'a2-b': 'test' });
    expect(splits['a2-a']).toBe('test');
    expect(splits['a2-b']).toBe('test');
    expect(splits['a2-c']).toBe('dev');
  });

  it('rejects a family that mixes strata', () => {
    const samples = [...fam('mixed', 'A1', 2), ...fam('mixed', 'A2', 1)];
    expect(() => assignSplits(samples, {})).toThrow(SplitError);
  });

  it('strata separate benign from hard negatives', () => {
    expect(stratumOf({ ...base, class: null, hard_negative: true })).toBe('hard_negative');
    expect(stratumOf({ ...base, class: null, hard_negative: false })).toBe('benign');
  });
});

describe('the checked-in corpus', () => {
  it('passes `corpus check`: up to date with the families, and splits match the lock', async () => {
    const logs: string[] = [];
    expect(await corpusCommand(['check'], CORPUS, (l) => logs.push(l)), logs.join('\n')).toBe(0);
    const samples = await loadCorpus(CORPUS);
    const families = new Map<string, Set<string>>();
    for (const s of samples)
      families.set(s.family, (families.get(s.family) ?? new Set()).add(s.split));
    expect([...families.values()].every((v) => v.size === 1)).toBe(true);
  });

  it('`corpus check` catches a moved split and a stale synthetic file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'corpus-'));
    cpSync(CORPUS, dir, { recursive: true });
    const file = join(dir, SYNTHETIC_FILE);
    const lines = readFileSync(file, 'utf8').trimEnd().split('\n');
    const first = JSON.parse(lines[0] ?? '{}') as { split: string };
    first.split = first.split === 'dev' ? 'test' : 'dev';
    lines[0] = JSON.stringify(first);
    writeFileSync(file, `${lines.join('\n')}\n`);
    const logs: string[] = [];
    expect(await corpusCommand(['check'], dir, (l) => logs.push(l))).toBe(1);
    expect(logs.join('\n')).toMatch(/is locked to/);
    expect(logs.join('\n')).toMatch(/out of date/);
    expect(JSON.parse(readFileSync(join(dir, LOCK_FILE), 'utf8'))).toHaveProperty('families');
  });
});

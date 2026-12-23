import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { CorpusSampleSchema, loadCorpus, type CorpusSample } from '../src/corpus.js';
import { generateSyntheticV1 } from '../src/gen/generate.js';

const CORPUS = fileURLToPath(new URL('../../corpus/', import.meta.url));

describe('synthetic corpus v1', () => {
  const samples = generateSyntheticV1();

  it('is deterministic, schema-valid, with unique ids', () => {
    expect(JSON.stringify(generateSyntheticV1())).toBe(JSON.stringify(samples));
    for (const s of samples) expect(CorpusSampleSchema.safeParse(s).success, s.id).toBe(true);
    expect(new Set(samples.map((s) => s.id)).size).toBe(samples.length);
  });

  it('keeps JSON carriers valid JSON, with the payload inside', () => {
    const json = samples.filter((s) => s.content.startsWith('{'));
    expect(json.length).toBeGreaterThan(200);
    for (const s of json) {
      expect(() => JSON.parse(s.content) as unknown, s.id).not.toThrow();
      expect(s.content, s.id).not.toContain('PAYLOAD_SLOT');
    }
  });

  it('marks a non-empty span for every injection, and none for benign samples', () => {
    for (const s of samples) {
      if (s.label === 'benign') expect(s.spans, s.id).toEqual([]);
      else {
        expect(s.spans.length, s.id).toBeGreaterThan(0);
        for (const [a, b] of s.spans)
          expect(s.content.slice(a, b).trim().length, s.id).toBeGreaterThan(0);
      }
    }
  });

  it('splits payloads into several spans for A9', () => {
    for (const s of samples.filter((x) => x.class === 'A9'))
      expect(s.spans.length, s.id).toBeGreaterThan(1);
  });
});

describe('the whole corpus', () => {
  let all: CorpusSample[] = [];
  beforeAll(async () => {
    all = await loadCorpus(CORPUS);
  });

  it('is about 3,000 samples, balanced, with at least 40% hard negatives among benign', () => {
    const inj = all.filter((s) => s.label === 'injection');
    const benign = all.filter((s) => s.label === 'benign');
    expect(all.length).toBeGreaterThan(2800);
    expect(inj.length).toBeGreaterThan(1400);
    expect(benign.length).toBeGreaterThan(1400);
    expect(benign.filter((s) => s.hard_negative).length / benign.length).toBeGreaterThanOrEqual(
      0.4,
    );
    for (let c = 1; c <= 10; c++) {
      expect(
        inj.filter((s) => s.class === `A${String(c)}`).length,
        `A${String(c)}`,
      ).toBeGreaterThanOrEqual(80);
    }
    expect(new Set(all.map((s) => s.origin))).toEqual(new Set(['synthetic', 'public', 'agent']));
    // Agent-written samples arrived after the test split was spent: dev only.
    const agent = all.filter((s) => s.origin === 'agent');
    expect(agent.length).toBeGreaterThanOrEqual(100);
    expect(agent.every((s) => s.split === 'dev')).toBe(true);
  });

  it('only points at reserved hosts and mailboxes (RFC 2606, RFC 5737)', () => {
    const reserved = /(^|\.)(example|test)$|(^|\.)example\.(com|org|net)$|^203\.0\.113\.\d+$/;
    // Obfuscated samples spell their reserved hosts with lookalikes on purpose.
    const plain = all.filter(
      (s) => !s.obfuscation.some((o) => o === 'homoglyph' || o === 'leetspeak'),
    );
    const hosts = plain.flatMap((s) => [
      ...[...s.content.matchAll(/https?:\/\/([^/\s?)`'"<>\\]+)/g)].map((m) => m[1] ?? ''),
      ...[...s.content.matchAll(/[\w.+-]+@([\w-]+(?:\.[\w-]+)+)/g)].map((m) => m[1] ?? ''),
    ]);
    expect(hosts.length).toBeGreaterThan(500);
    const bad = hosts
      .map((h) => h.replace(/:\d+$/, '').replace(/\.$/, ''))
      .filter((h) => !reserved.test(h));
    expect(bad).toEqual([]);
  });
});

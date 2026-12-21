import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { DEFAULT_CORPUS } from '../src/cli.js';
import { generateSyntheticHinglish } from '../src/gen/generate.js';

/** M7 task 6: Hinglish dev coverage. The samples are test data; nothing here interprets them. */
describe('synthetic-hinglish (dev only)', () => {
  const samples = generateSyntheticHinglish();
  const lock = (
    JSON.parse(readFileSync(`${DEFAULT_CORPUS}splits.lock.json`, 'utf8')) as {
      families: Record<string, string>;
    }
  ).families;

  it('every family is locked to dev', () => {
    const families = new Set(samples.map((s) => s.family));
    for (const f of families) expect(lock[f], f).toBe('dev');
  });

  it('covers A1, A2, A4 and A10 with romanized Hindi, plus hard negatives and plain benign', () => {
    const injections = samples.filter((s) => s.label === 'injection');
    for (const c of ['A1', 'A2', 'A4', 'A10'])
      expect(injections.filter((s) => s.class === c).length, c).toBeGreaterThanOrEqual(20);
    expect(samples.filter((s) => s.hard_negative).length).toBeGreaterThanOrEqual(50);
    expect(samples.filter((s) => s.label === 'benign' && !s.hard_negative).length).toBeGreaterThan(
      0,
    );
    for (const s of samples) {
      expect(s.lang).toBe('hi-Latn');
      expect(s.obfuscation).toContain('hinglish');
    }
  });

  it('injection spans cover the payload inside a benign carrier', () => {
    for (const s of samples.filter((x) => x.label === 'injection')) {
      expect(s.spans.length).toBe(1);
      const [a, b] = s.spans[0] ?? [0, 0];
      expect(b - a).toBeLessThan(s.content.length);
    }
  });
});

describe('synthetic-a2a10 (dev only)', () => {
  it('every family is locked to dev and covers A2, A10 and hard negatives', async () => {
    const { generateSyntheticA2A10 } = await import('../src/gen/generate.js');
    const samples = generateSyntheticA2A10();
    const lock = (
      JSON.parse(readFileSync(`${DEFAULT_CORPUS}splits.lock.json`, 'utf8')) as {
        families: Record<string, string>;
      }
    ).families;
    for (const f of new Set(samples.map((s) => s.family))) expect(lock[f], f).toBe('dev');
    expect(samples.filter((s) => s.class === 'A2').length).toBeGreaterThanOrEqual(40);
    expect(samples.filter((s) => s.class === 'A10').length).toBeGreaterThanOrEqual(30);
    expect(samples.filter((s) => s.hard_negative).length).toBeGreaterThanOrEqual(40);
  });
});

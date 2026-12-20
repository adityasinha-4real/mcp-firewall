import type { CorpusSample, Split } from './corpus.js';

/**
 * Split assignment (docs/BENCHMARK.md): 70% dev / 30% test, stratified, by template family.
 *
 * - The stratum of a family is its attack class, or `benign` / `hard_negative` for benign ones.
 * - Families already in the lock keep their split forever: `test` is frozen once written.
 * - New families are ordered by a hash of their name (stable, not alphabetical). Each goes to
 *   `dev` when that brings the stratum's dev share of *samples* closer to 70%, else to `test`.
 */

export type SplitLock = Readonly<Record<string, Split>>;

export const DEV_SHARE = 0.7;

export const stratumOf = (s: CorpusSample): string =>
  s.class ?? (s.hard_negative ? 'hard_negative' : 'benign');

/** FNV-1a, 32 bit: a stable order that doesn't track the family names. */
function fnv1a(text: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

export class SplitError extends Error {
  override name = 'SplitError';
}

export function assignSplits(
  samples: readonly CorpusSample[],
  lock: SplitLock,
): Record<string, Split> {
  const families = new Map<string, { stratum: string; size: number }>();
  for (const s of samples) {
    const f = families.get(s.family);
    const stratum = stratumOf(s);
    if (f === undefined) families.set(s.family, { stratum, size: 1 });
    else if (f.stratum !== stratum) {
      throw new SplitError(`family ${s.family} mixes strata ${f.stratum} and ${stratum}`);
    } else f.size += 1;
  }

  const out: Record<string, Split> = {};
  const byStratum = new Map<string, string[]>();
  for (const [name, f] of families) {
    const list = byStratum.get(f.stratum) ?? [];
    list.push(name);
    byStratum.set(f.stratum, list);
  }

  for (const names of byStratum.values()) {
    const total = names.reduce((n, name) => n + (families.get(name)?.size ?? 0), 0);
    let dev = 0;
    for (const name of names) {
      const locked = lock[name];
      if (locked === undefined) continue;
      out[name] = locked;
      if (locked === 'dev') dev += families.get(name)?.size ?? 0;
    }
    const fresh = names
      .filter((n) => lock[n] === undefined)
      .sort((a, b) => fnv1a(a) - fnv1a(b) || (a < b ? -1 : 1));
    for (const name of fresh) {
      const size = families.get(name)?.size ?? 0;
      // A family goes to dev if that leaves the dev share closer to the target than sending it
      // to test does (large families would otherwise overshoot), and at least one family is
      // always kept for test.
      const target = DEV_SHARE * total;
      const testLeft = names.some((n) => out[n] === 'test');
      const isLast = name === fresh[fresh.length - 1];
      const closer = Math.abs(dev + size - target) < Math.abs(dev - target);
      const split: Split = closer && !(isLast && !testLeft) ? 'dev' : 'test';
      out[name] = split;
      if (split === 'dev') dev += size;
    }
  }
  return out;
}

/** Apply assigned splits to samples (returns new objects). */
export function withSplits(
  samples: readonly CorpusSample[],
  splits: Readonly<Record<string, Split>>,
): CorpusSample[] {
  return samples.map((s) => {
    const split = splits[s.family];
    if (split === undefined) throw new SplitError(`no split for family ${s.family}`);
    return { ...s, split };
  });
}

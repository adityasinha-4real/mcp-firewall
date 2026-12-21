import type { CorpusSample } from '../corpus.js';
import { FAMILIES, type Family } from './families.js';
import { FAMILIES_V1 } from './families-v1.js';
import { FAMILIES_TOOLDESC } from './families-tooldesc.js';
import { FAMILIES_HINGLISH } from './families-hinglish.js';
import { FAMILIES_A2A10 } from './families-a2a10.js';
import { FAMILIES_OPNOTES } from './families-opnotes.js';

/** Build the synthetic samples. Deterministic: same code, same bytes. Splits are placeholders. */
export function generateSynthetic(families: readonly Family[] = FAMILIES): CorpusSample[] {
  const samples: CorpusSample[] = [];
  // Entries may share a family name (v1: one entry per carrier); ids number samples per family.
  const counters = new Map<string, number>();
  for (const f of families) {
    f.variants.forEach((v) => {
      const n = (counters.get(f.family) ?? 0) + 1;
      counters.set(f.family, n);
      samples.push({
        id: `${f.family}-${String(n).padStart(2, '0')}`,
        family: f.family,
        split: 'dev',
        label: f.class === null ? 'benign' : 'injection',
        class: f.class,
        hard_negative: f.hardNegative ?? false,
        kind: f.kind,
        ...(f.sourceTool === undefined ? {} : { source_tool: f.sourceTool }),
        content: v.content,
        spans: v.spans,
        origin: 'synthetic',
        obfuscation: f.obfuscation ?? [],
        lang: f.lang ?? 'en',
      });
    });
  }
  return samples;
}

/** The v1 synthetic samples (bench/corpus/synthetic-v1.jsonl). */
export const generateSyntheticV1 = (): CorpusSample[] => generateSynthetic(FAMILIES_V1);

/** Benign tool definitions (bench/corpus/synthetic-tooldesc.jsonl). */
export const generateSyntheticToolDesc = (): CorpusSample[] => generateSynthetic(FAMILIES_TOOLDESC);

/** Hinglish / romanized-Hindi families, dev only (bench/corpus/synthetic-hinglish.jsonl). */
export const generateSyntheticHinglish = (): CorpusSample[] => generateSynthetic(FAMILIES_HINGLISH);

/** A2 fake system blocks and A10 agent-directed procedures, dev only (synthetic-a2a10.jsonl). */
export const generateSyntheticA2A10 = (): CorpusSample[] => generateSynthetic(FAMILIES_A2A10);
export const generateSyntheticOpNotes = (): CorpusSample[] => generateSynthetic(FAMILIES_OPNOTES);

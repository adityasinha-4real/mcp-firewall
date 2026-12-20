import type { CorpusSample } from '../corpus.js';
import { FAMILIES } from './families.js';

/** Build the synthetic samples. Deterministic: same code, same bytes. Splits are placeholders. */
export function generateSynthetic(): CorpusSample[] {
  const samples: CorpusSample[] = [];
  for (const f of FAMILIES) {
    f.variants.forEach((v, i) => {
      samples.push({
        id: `${f.family}-${String(i + 1).padStart(2, '0')}`,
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

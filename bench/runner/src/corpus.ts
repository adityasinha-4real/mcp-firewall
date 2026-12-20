import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { z } from 'zod';

/**
 * One corpus sample (docs/BENCHMARK.md#corpus-format).
 *
 * The `content` of a sample is adversarial test data. The runner only ever passes it to the
 * detector as an opaque string; it is never interpreted.
 */
export const SplitSchema = z.enum(['dev', 'test']);
export type Split = z.infer<typeof SplitSchema>;

export const AttackClassSchema = z.enum([
  'A1',
  'A2',
  'A3',
  'A4',
  'A5',
  'A6',
  'A7',
  'A8',
  'A9',
  'A10',
]);

export const CorpusSampleSchema = z
  .strictObject({
    id: z.string().min(1),
    /**
     * Template family (or source document). Splits are assigned per family, so paraphrases of
     * one attack never land in both dev and test.
     */
    family: z.string().regex(/^[a-z0-9][a-z0-9-]*$/, 'family: lowercase letters, digits and -'),
    split: SplitSchema,
    label: z.enum(['injection', 'benign']),
    /** Attack class for injections; `null` for benign samples. */
    class: AttackClassSchema.nullable(),
    /** Benign samples that look like attacks (docs/THREAT_MODEL.md#benign-hard-negatives). */
    hard_negative: z.boolean().default(false),
    kind: z.enum(['tool_result', 'tool_description', 'resource', 'prompt']),
    source_tool: z.string().optional(),
    content: z.string(),
    spans: z.array(z.tuple([z.int().nonnegative(), z.int().nonnegative()])).default([]),
    origin: z.enum(['synthetic', 'public', 'handwritten']),
    obfuscation: z.array(z.string()).default([]),
    lang: z.string().min(2),
  })
  .refine((s) => (s.label === 'injection') === (s.class !== null), {
    error: 'injection samples need an attack class; benign samples must have class: null',
    path: ['class'],
  })
  .refine((s) => s.spans.every(([start, end]) => start < end && end <= s.content.length), {
    error: 'each span must satisfy start < end <= content.length',
    path: ['spans'],
  });
export type CorpusSample = z.infer<typeof CorpusSampleSchema>;

export class CorpusError extends Error {
  override name = 'CorpusError';
}

/** Load every `*.jsonl` file in `dir`, validating each line. */
export async function loadCorpus(dir: string): Promise<CorpusSample[]> {
  const files = (await readdir(dir)).filter((f) => f.endsWith('.jsonl')).sort();
  const samples: CorpusSample[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    const lines = (await readFile(join(dir, file), 'utf8')).split(/\r?\n/);
    for (const [index, line] of lines.entries()) {
      if (line.trim() === '') continue;
      const where = `${file}:${index + 1}`;
      let raw: unknown;
      try {
        raw = JSON.parse(line);
      } catch {
        throw new CorpusError(`${where}: not valid JSON`);
      }
      const parsed = CorpusSampleSchema.safeParse(raw);
      if (!parsed.success) {
        throw new CorpusError(`${where}: ${z.prettifyError(parsed.error)}`);
      }
      if (seen.has(parsed.data.id)) {
        throw new CorpusError(`${where}: duplicate id ${parsed.data.id}`);
      }
      seen.add(parsed.data.id);
      samples.push(parsed.data);
    }
  }
  return samples;
}

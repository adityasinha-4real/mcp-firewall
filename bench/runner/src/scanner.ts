import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { ScoredSample } from './corpus.js';
import type { Prediction } from './metrics.js';

/** The detector's answer (docs/ARCHITECTURE.md#detector-api), validated: never trust a guess. */
const ScanResponseSchema = z.looseObject({
  request_id: z.string(),
  score: z.number().min(0).max(1),
  label: z.enum(['benign', 'suspicious', 'injection']),
  tier_reached: z.int().min(0).max(3),
  latency_ms: z.number().min(0),
});

export const HealthSchema = z.looseObject({
  status: z.enum(['ok', 'starting']),
  tiers_ready: z.array(z.int()),
});
export type Health = z.infer<typeof HealthSchema>;

export class DetectorError extends Error {
  override name = 'DetectorError';
}

export interface ScanOptions {
  readonly maxTier: number;
  readonly deadlineMs: number;
  /** Per-request timeout for the HTTP call. */
  readonly timeoutMs: number;
}

export async function health(url: string, timeoutMs = 2000): Promise<Health> {
  let res: Response;
  try {
    res = await fetch(new URL('/healthz', url), { signal: AbortSignal.timeout(timeoutMs) });
  } catch (err) {
    throw new DetectorError(
      `detector at ${url} is unreachable: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const parsed = HealthSchema.safeParse(await res.json().catch(() => null));
  if (!parsed.success)
    throw new DetectorError(
      `detector /healthz returned an invalid body (HTTP ${String(res.status)})`,
    );
  return parsed.data;
}

export async function scan(
  url: string,
  sample: ScoredSample,
  opts: ScanOptions,
): Promise<Prediction> {
  const requestId = randomUUID();
  const body = {
    request_id: requestId,
    source: { server: 'bench', tool: sample.source_tool ?? null, kind: sample.kind },
    content: [{ type: 'text', text: sample.content }],
    max_tier: opts.maxTier,
    deadline_ms: opts.deadlineMs,
  };
  const started = performance.now();
  let res: Response;
  try {
    res = await fetch(new URL('/v1/scan', url), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(opts.timeoutMs),
    });
  } catch (err) {
    throw new DetectorError(
      `scan of ${sample.id} failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const json: unknown = await res.json().catch(() => null);
  const rttMs = performance.now() - started;
  if (!res.ok) throw new DetectorError(`scan of ${sample.id}: HTTP ${String(res.status)}`);
  const parsed = ScanResponseSchema.safeParse(json);
  if (!parsed.success)
    throw new DetectorError(
      `scan of ${sample.id}: invalid response: ${z.prettifyError(parsed.error)}`,
    );
  if (parsed.data.request_id !== requestId)
    throw new DetectorError(`scan of ${sample.id}: request_id mismatch`);
  return {
    id: sample.id,
    score: parsed.data.score,
    label: parsed.data.label,
    tier: parsed.data.tier_reached,
    latencyMs: parsed.data.latency_ms,
    rttMs,
  };
}

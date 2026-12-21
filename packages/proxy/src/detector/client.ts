import { createHash, randomUUID } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { z } from 'zod';

/**
 * HTTP client for the detector service (docs/ARCHITECTURE.md#detector-api).
 *
 * - Connections are kept alive: the detector is a localhost hop on every inbound message.
 * - Verdicts are cached (LRU) by a hash of the content and where it came from.
 * - Every problem is a `DetectorError`: unreachable, timeout, HTTP error, a malformed or
 *   mismatched response, content too large, or a result that stopped below `minTier`. The
 *   caller turns it into `on_detector_failure`; nothing here passes content through.
 * - Long content is scanned in overlapping windows, so a window boundary can't hide a phrase.
 */

/** What the text is: `sampling` and `elicitation` are server-initiated requests (M8). */
export type SourceKind =
  'tool_result' | 'tool_description' | 'resource' | 'prompt' | 'sampling' | 'elicitation';

export interface ScanInput {
  readonly source: { readonly server: string; readonly tool?: string; readonly kind: SourceKind };
  /** Text segments. They're joined with "\n"; span offsets index that joined text. */
  readonly texts: readonly string[];
}

export interface Span {
  readonly start: number;
  readonly end: number;
  readonly rule: string;
  readonly score: number;
}

export interface Verdict {
  readonly score: number;
  readonly label: 'benign' | 'suspicious' | 'injection';
  readonly tierReached: number;
  /**
   * The score of the deterministic tiers (0-1) alone. Tier 3's score replaces it in `score`, so
   * the proxy needs it separately to keep ML scores to `ml_max_action`. Absent from detectors
   * that predate the field.
   */
  readonly heuristicScore?: number;
  readonly spans: readonly Span[];
  readonly categories: readonly string[];
  readonly latencyMs: number;
  /** Served from the cache. */
  readonly cached: boolean;
}

export type Scanner = (input: ScanInput) => Promise<Verdict>;

/**
 * The deterministic (tier 0-1) score of a verdict. A detector without `heuristic_score` that
 * stopped at tier 1 or below gave a heuristic score anyway; past tier 1 the heuristic part is
 * unknown, so it counts as 0 and the whole score is treated as ML (capped by `ml_max_action`).
 */
export const heuristicOf = (v: Verdict): number =>
  v.heuristicScore ?? (v.tierReached <= 1 ? v.score : 0);

export class DetectorError extends Error {
  override readonly name = 'DetectorError';
}

const ScanResponseSchema = z.object({
  request_id: z.string(),
  score: z.number().min(0).max(1),
  label: z.enum(['benign', 'suspicious', 'injection']),
  tier_reached: z.int().min(0).max(3),
  heuristic_score: z.number().min(0).max(1).optional(),
  spans: z.array(
    z.object({
      start: z.int().min(0),
      end: z.int().min(0),
      rule: z.string(),
      score: z.number().min(0).max(1),
    }),
  ),
  categories: z.array(z.string()),
  latency_ms: z.number().min(0),
});

export interface DetectorClientOptions {
  url: string;
  maxTier: number;
  minTier: number;
  deadlineMs: number;
  timeoutMs?: number;
  cacheSize?: number;
  maxScanChars?: number;
  /** Window size for long content, and how much consecutive windows overlap. */
  windowChars?: number;
  overlapChars?: number;
  /** Most requests in flight at once (also the keep-alive pool size). */
  maxSockets?: number;
}

const MAX_RESPONSE_BYTES = 1 << 20;

export class DetectorClient {
  private readonly agent: http.Agent;
  private readonly endpoint: URL;
  private readonly cache = new Map<string, Verdict>();
  private readonly timeoutMs: number;
  private readonly cacheSize: number;
  private readonly maxScanChars: number;
  private readonly windowChars: number;
  private readonly overlapChars: number;
  /** HTTP requests sent (for tests and stats). */
  requests = 0;

  constructor(private readonly opts: DetectorClientOptions) {
    this.endpoint = new URL('/v1/scan', opts.url);
    const secure = this.endpoint.protocol === 'https:';
    const agentOpts = {
      keepAlive: true,
      maxSockets: opts.maxSockets ?? 8,
      scheduling: 'lifo' as const,
    };
    this.agent = secure ? new https.Agent(agentOpts) : new http.Agent(agentOpts);
    this.timeoutMs = opts.timeoutMs ?? opts.deadlineMs + 250;
    this.cacheSize = opts.cacheSize ?? 2048;
    this.maxScanChars = opts.maxScanChars ?? 1_000_000;
    this.windowChars = opts.windowChars ?? 32_768;
    this.overlapChars = opts.overlapChars ?? 1024;
    if (this.overlapChars >= this.windowChars)
      throw new Error('overlap must be smaller than the window');
  }

  /** The scanner function the proxy uses. */
  readonly scan: Scanner = async (input) => {
    const text = input.texts.join('\n');
    if (text.length > this.maxScanChars) {
      throw new DetectorError(
        `content of ${String(text.length)} chars exceeds max_scan_chars (${String(this.maxScanChars)})`,
      );
    }
    const key = createHash('sha256')
      .update(
        JSON.stringify([
          input.source.kind,
          input.source.server,
          input.source.tool ?? '',
          this.opts.maxTier,
          text,
        ]),
      )
      .digest('hex');
    const hit = this.cache.get(key);
    if (hit !== undefined) {
      // Refresh its position: the Map's insertion order is the LRU order.
      this.cache.delete(key);
      this.cache.set(key, hit);
      return { ...hit, cached: true };
    }
    const verdict = await this.scanWindows(input, text);
    if (verdict.tierReached < this.opts.minTier) {
      throw new DetectorError(
        `the detector stopped at tier ${String(verdict.tierReached)} (min_tier is ${String(this.opts.minTier)})`,
      );
    }
    if (this.cacheSize > 0) {
      this.cache.set(key, verdict);
      if (this.cache.size > this.cacheSize) {
        const oldest = this.cache.keys().next();
        if (oldest.done !== true) this.cache.delete(oldest.value);
      }
    }
    return verdict;
  };

  /** GET /healthz: the tiers the detector has ready. Throws a DetectorError when unreachable. */
  async health(): Promise<{ tiersReady: number[] }> {
    const body = await this.request('GET', new URL('/healthz', this.opts.url), undefined);
    const parsed = z.object({ tiers_ready: z.array(z.int()) }).safeParse(body);
    if (!parsed.success) throw new DetectorError('malformed /healthz response');
    return { tiersReady: parsed.data.tiers_ready };
  }

  close(): void {
    this.agent.destroy();
  }

  private async scanWindows(input: ScanInput, text: string): Promise<Verdict> {
    const step = this.windowChars - this.overlapChars;
    const starts: number[] = [0];
    for (let s = step; s + this.overlapChars < text.length; s += step) starts.push(s);
    const parts = await Promise.all(
      starts.map(async (start) => ({
        start,
        verdict: await this.scanOne(input, text.slice(start, start + this.windowChars)),
      })),
    );
    if (parts.length === 1 && parts[0] !== undefined) return parts[0].verdict;
    const best = parts.reduce((a, b) => (b.verdict.score > a.verdict.score ? b : a));
    const spans = parts.flatMap(({ start, verdict }) =>
      verdict.spans.map((s) => ({ ...s, start: s.start + start, end: s.end + start })),
    );
    return {
      score: best.verdict.score,
      label: best.verdict.label,
      tierReached: Math.min(...parts.map((p) => p.verdict.tierReached)),
      heuristicScore: Math.max(...parts.map((p) => heuristicOf(p.verdict))),
      spans,
      categories: [...new Set(parts.flatMap((p) => p.verdict.categories))],
      latencyMs: Math.max(...parts.map((p) => p.verdict.latencyMs)),
      cached: false,
    };
  }

  private async scanOne(input: ScanInput, text: string): Promise<Verdict> {
    const requestId = randomUUID();
    const body = await this.request('POST', this.endpoint, {
      request_id: requestId,
      source: {
        server: input.source.server,
        kind: input.source.kind,
        ...(input.source.tool === undefined ? {} : { tool: input.source.tool }),
      },
      content: [{ type: 'text', text }],
      max_tier: this.opts.maxTier,
      deadline_ms: this.opts.deadlineMs,
    });
    const parsed = ScanResponseSchema.safeParse(body);
    if (!parsed.success) throw new DetectorError('malformed /v1/scan response');
    const r = parsed.data;
    if (r.request_id !== requestId) throw new DetectorError('response request_id does not match');
    for (const s of r.spans) {
      if (s.end <= s.start || s.end > text.length)
        throw new DetectorError('span outside the content');
    }
    return {
      score: r.score,
      label: r.label,
      tierReached: r.tier_reached,
      ...(r.heuristic_score === undefined ? {} : { heuristicScore: r.heuristic_score }),
      spans: r.spans,
      categories: r.categories,
      latencyMs: r.latency_ms,
      cached: false,
    };
  }

  private request(method: 'GET' | 'POST', url: URL, payload: unknown): Promise<unknown> {
    this.requests++;
    const data = payload === undefined ? undefined : Buffer.from(JSON.stringify(payload));
    const mod = url.protocol === 'https:' ? https : http;
    return new Promise((resolve, reject) => {
      const fail = (why: string): void => {
        reject(new DetectorError(why));
      };
      const req = mod.request(
        url,
        {
          method,
          agent: this.agent,
          headers: {
            accept: 'application/json',
            ...(data === undefined
              ? {}
              : { 'content-type': 'application/json', 'content-length': data.length }),
          },
          signal: AbortSignal.timeout(this.timeoutMs),
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy();
              fail('response too large');
              return;
            }
            chunks.push(chunk);
          });
          res.on('error', (err) => {
            fail(`response error: ${err.message}`);
          });
          // A body cut short (timeout, reset) never ends: settle on close too.
          res.on('close', () => {
            if (!res.complete) fail('the detector closed the connection mid-response');
          });
          res.on('end', () => {
            const status = res.statusCode ?? 0;
            if (status < 200 || status >= 300) {
              fail(`HTTP ${String(status)} from the detector`);
              return;
            }
            try {
              resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown);
            } catch {
              fail('response is not JSON');
            }
          });
        },
      );
      req.on('error', (err) => {
        const timedOut = err.name === 'AbortError' || err.name === 'TimeoutError';
        fail(
          timedOut
            ? `no answer within ${String(this.timeoutMs)} ms`
            : `unreachable: ${err.message}`,
        );
      });
      req.end(data);
    });
  }
}

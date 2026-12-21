import type { Span } from '../detector/client.js';

/**
 * Inbound content as text segments, and the rewrites for each action.
 *
 * Every string leaf of a result is a segment, except values the model never reads as text
 * (`type`, `mimeType`, base64 `data`/`blob`, `_meta`, `resultType`). Walking every leaf, rather
 * than only known fields, means a field added by a later protocol revision is still scanned.
 * Object keys are scanned too (a JSON Schema property name reaches the model), but a key can't
 * be redacted, so a span in one escalates a redaction to a block.
 */

export type Path = readonly (string | number)[];

export interface Segment {
  readonly path: Path;
  readonly text: string;
  /** Keys and over-deep subtrees: scanned, but they can't be redacted in place. */
  readonly fixed: boolean;
}

const SKIP_KEYS = new Set(['type', 'mimeType', 'data', 'blob', '_meta', 'resultType']);
const MAX_DEPTH = 64;

export function segmentsOf(value: unknown): Segment[] {
  const out: Segment[] = [];
  const walk = (v: unknown, path: (string | number)[], depth: number): void => {
    if (typeof v === 'string') {
      if (v.length > 0) out.push({ path, text: v, fixed: false });
      return;
    }
    if (typeof v !== 'object' || v === null) return;
    if (depth >= MAX_DEPTH) {
      out.push({ path, text: JSON.stringify(v), fixed: true });
      return;
    }
    if (Array.isArray(v)) {
      v.forEach((item, i) => {
        walk(item, [...path, i], depth + 1);
      });
      return;
    }
    for (const [k, child] of Object.entries(v)) {
      if (SKIP_KEYS.has(k)) continue;
      // Short identifiers (`path`, `properties`) can't carry an instruction; anything else can.
      if (k.length > 24 || !/^[A-Za-z0-9_$.-]*$/.test(k))
        out.push({ path: [...path, k], text: k, fixed: true });
      walk(child, [...path, k], depth + 1);
    }
  };
  walk(value, [], 0);
  return out;
}

/** Spans from the joined text ("\n" between segments), clipped and merged per segment. */
export function spansBySegment(
  segments: readonly Segment[],
  spans: readonly Span[],
): { start: number; end: number; rules: Set<string> }[][] {
  const result = segments.map(() => [] as { start: number; end: number; rules: Set<string> }[]);
  let offset = 0;
  segments.forEach((seg, i) => {
    const lo = offset;
    const hi = offset + seg.text.length;
    const mine = spans
      .filter((s) => s.start < hi && s.end > lo)
      .map((s) => ({
        start: Math.max(s.start, lo) - lo,
        end: Math.min(s.end, hi) - lo,
        rule: s.rule,
      }))
      .sort((a, b) => a.start - b.start);
    const merged = result[i] ?? [];
    for (const s of mine) {
      const last = merged.at(-1);
      if (last !== undefined && s.start <= last.end) {
        last.end = Math.max(last.end, s.end);
        last.rules.add(s.rule);
      } else {
        merged.push({ start: s.start, end: s.end, rules: new Set([s.rule]) });
      }
    }
    offset = hi + 1;
  });
  return result;
}

function setAt(root: unknown, path: Path, value: string): void {
  let node = root as Record<string | number, unknown>;
  for (const key of path.slice(0, -1)) node = node[key] as Record<string | number, unknown>;
  const last = path.at(-1);
  if (last !== undefined) node[last] = value;
}

function getAt(root: unknown, path: Path): unknown {
  let node: unknown = root;
  for (const key of path) node = (node as Record<string | number, unknown>)[key];
  return node;
}

export const redactionMarker = (rules: Iterable<string>): string =>
  `[redacted by mcp-firewall: ${[...rules].join(', ')}]`;

/**
 * Replace the flagged spans in a copy of `result`. Returns undefined when there's nothing it can
 * redact in place (no spans, or a span in a key): the caller blocks instead.
 */
export function redact(
  result: unknown,
  spans: readonly Span[],
): { value: unknown; count: number } | undefined {
  const segments = segmentsOf(result);
  const per = spansBySegment(segments, spans);
  if (per.every((s) => s.length === 0)) return undefined;
  if (segments.some((seg, i) => seg.fixed && (per[i]?.length ?? 0) > 0)) return undefined;
  const copy = structuredClone(result);
  let count = 0;
  segments.forEach((seg, i) => {
    const hits = per[i] ?? [];
    if (hits.length === 0) return;
    let text = '';
    let at = 0;
    for (const h of hits) {
      text += seg.text.slice(at, h.start) + redactionMarker(h.rules);
      at = h.end;
      count++;
    }
    setAt(copy, seg.path, text + seg.text.slice(at));
  });
  return { value: copy, count };
}

/**
 * Rewrite every string leaf the model reads (not keys, which can't change in place). Returns a
 * copy, or undefined when `fn` changed nothing.
 */
export function mapText(result: unknown, fn: (text: string) => string): unknown {
  const segments = segmentsOf(result).filter((s) => !s.fixed);
  let copy: unknown;
  for (const seg of segments) {
    const next = fn(seg.text);
    if (next === seg.text) continue;
    copy ??= structuredClone(result);
    setAt(copy, seg.path, next);
  }
  return copy;
}

/** Put a notice where the model reads it first. Works on a copy. */
export function prependNotice(result: unknown, notice: string): unknown {
  const copy = structuredClone(result) as Record<string, unknown>;
  // A tool result: the notice is its own text block, ahead of the content.
  if (Array.isArray(copy.content)) {
    copy.content = [{ type: 'text', text: notice }, ...(copy.content as unknown[])];
    return copy;
  }
  const segments = segmentsOf(copy).filter((s) => !s.fixed);
  const target = segments.find((s) => s.path.at(-1) === 'text') ?? segments[0];
  if (target === undefined) return copy;
  const current = getAt(copy, target.path);
  setAt(copy, target.path, `${notice}\n\n${typeof current === 'string' ? current : ''}`);
  return copy;
}

export type InboundMethod = 'tools/call' | 'resources/read' | 'prompts/get';

/** A result of the same shape that carries only the firewall's notice. */
export function blockedResult(method: InboundMethod, original: unknown, notice: string): unknown {
  const o = (typeof original === 'object' && original !== null ? original : {}) as Record<
    string,
    unknown
  >;
  const keep = 'resultType' in o ? { resultType: o.resultType } : {};
  switch (method) {
    case 'tools/call':
      return { ...keep, content: [{ type: 'text', text: notice }], isError: true };
    case 'resources/read': {
      const first = Array.isArray(o.contents)
        ? (o.contents[0] as Record<string, unknown> | undefined)
        : undefined;
      const uri = typeof first?.uri === 'string' ? first.uri : '';
      return { ...keep, contents: [{ uri, mimeType: 'text/plain', text: notice }] };
    }
    case 'prompts/get':
      return { ...keep, messages: [{ role: 'user', content: { type: 'text', text: notice } }] };
  }
}

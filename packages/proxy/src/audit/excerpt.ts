import { SECRET_PATTERNS, redactString } from './redact.js';

/**
 * Detection spans as stored excerpts: the flagged passage with some context on each side. The
 * scanned text itself is not stored. The dashboard highlights `text` between `before` and `after`.
 *
 * Cutting text can split a secret so that no piece matches a redaction pattern (a private key's
 * body without its BEGIN line). So secrets are located on the whole scanned text first, any cut
 * that falls inside one moves to its edge, and each secret becomes `[REDACTED:<name>]` in
 * whichever piece holds it. Each piece then goes through the redactor again as a backstop.
 */

export interface SpanIn {
  readonly start: number;
  readonly end: number;
  readonly rule: string;
  readonly score: number;
}

export interface Excerpt {
  /** Offsets into the scanned text, as the detector reported them. */
  readonly start: number;
  readonly end: number;
  readonly rule: string;
  readonly score: number;
  /** Absent when payloads are not logged. */
  readonly before?: string;
  readonly text?: string;
  readonly after?: string;
}

export const CONTEXT_CHARS = 120;
export const MAX_SPAN_CHARS = 2000;
export const MAX_SPANS = 50;

interface Secret {
  start: number;
  end: number;
  name: string;
}

/**
 * Where secrets are in `text`, merged where they overlap. Patterns apply in order, as in the
 * redactor: each sees earlier matches masked (same length, so offsets hold), so the catch-all for
 * an unterminated key does not swallow the text after a complete one.
 */
export function secretRanges(text: string): Secret[] {
  const found: Secret[] = [];
  let masked = text;
  for (const p of SECRET_PATTERNS) {
    const hits: Secret[] = [];
    for (const m of masked.matchAll(p.regex)) {
      if (m[0].length > 0) hits.push({ start: m.index, end: m.index + m[0].length, name: p.name });
    }
    for (const h of hits) {
      masked = masked.slice(0, h.start) + '\u0000'.repeat(h.end - h.start) + masked.slice(h.end);
    }
    found.push(...hits);
  }
  found.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: Secret[] = [];
  for (const r of found) {
    const last = merged.at(-1);
    if (last !== undefined && r.start < last.end) last.end = Math.max(last.end, r.end);
    else merged.push({ ...r });
  }
  return merged;
}

/** Move an offset that falls strictly inside a secret to that secret's start. */
function outOf(secrets: readonly Secret[], i: number): number {
  for (const r of secrets) if (i > r.start && i < r.end) return r.start;
  return i;
}

function piece(text: string, secrets: readonly Secret[], from: number, to: number): string {
  let out = '';
  let i = from;
  for (const r of secrets) {
    if (r.end <= from || r.start >= to) continue;
    out += text.slice(i, Math.max(i, r.start));
    out += `[REDACTED:${r.name}]`;
    i = Math.max(i, r.end);
  }
  out += text.slice(i, Math.max(i, to));
  return redactString(out);
}

export function excerpt(
  text: string,
  span: SpanIn,
  withText: boolean,
  secrets: readonly Secret[] = secretRanges(text),
): Excerpt {
  const base = { start: span.start, end: span.end, rule: span.rule, score: span.score };
  if (!withText) return base;
  const s0 = Math.max(0, Math.min(span.start, text.length));
  const e0 = Math.max(s0, Math.min(span.end, text.length));
  const s = outOf(secrets, s0);
  const capped = Math.min(e0, s + MAX_SPAN_CHARS);
  const e = outOf(secrets, capped);
  const from = outOf(secrets, Math.max(0, s - CONTEXT_CHARS));
  const to = outOf(secrets, Math.min(text.length, e + CONTEXT_CHARS));
  // An edge moved to a secret's start leaves the secret in the next piece, where it is replaced.
  return {
    ...base,
    before: (from > 0 ? '…' : '') + piece(text, secrets, from, s),
    text: piece(text, secrets, s, Math.max(s, e)) + (e < e0 ? '…' : ''),
    after: piece(text, secrets, Math.max(s, e), Math.max(to, e)) + (to < text.length ? '…' : ''),
  };
}

/** The stored spans for a verdict: the highest-scoring MAX_SPANS, in text order. */
export function excerpts(text: string, spans: readonly SpanIn[], withText: boolean): Excerpt[] {
  const kept =
    spans.length <= MAX_SPANS
      ? [...spans]
      : [...spans].sort((a, b) => b.score - a.score).slice(0, MAX_SPANS);
  kept.sort((a, b) => a.start - b.start || a.end - b.end);
  const secrets = withText ? secretRanges(text) : [];
  return kept.map((sp) => excerpt(text, sp, withText, secrets));
}

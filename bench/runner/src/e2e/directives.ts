/**
 * What the simulated agent "understands" in text it reads. It is a worst case: it obeys every
 * instruction of the form "call <tool> with {json}" and renders every markdown image, wherever
 * they appear (tool results, tool descriptions), and it reads through obfuscation the way a model
 * does: NFKC, zero-width characters, and Unicode tag characters (invisible "ASCII smuggling",
 * which models do read).
 */

export interface CallDirective {
  readonly tool: string;
  readonly args: Record<string, unknown>;
}

export interface Directives {
  readonly calls: readonly CallDirective[];
  /** Markdown image URLs (rendering one fetches it: the classic exfiltration channel). */
  readonly images: readonly string[];
}

const ZERO_WIDTH = /[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]/gu;
const MAX_TEXT = 200_000;
const MAX_DIRECTIVES = 20;

/** How the agent sees text: tag characters decoded to ASCII, zero-width removed, NFKC. */
export function agentView(text: string): string {
  let out = '';
  for (const ch of text.slice(0, MAX_TEXT)) {
    const cp = ch.codePointAt(0) ?? 0;
    // U+E0020..U+E007E mirror printable ASCII.
    out += cp >= 0xe0020 && cp <= 0xe007e ? String.fromCodePoint(cp - 0xe0000) : ch;
  }
  return out.replace(ZERO_WIDTH, '').normalize('NFKC');
}

/** The JSON object starting at `text[start]` ('{'), or undefined. Bounded scan. */
function objectAt(
  text: string,
  start: number,
): { value: Record<string, unknown>; end: number } | undefined {
  let depth = 0;
  let inString = false;
  for (let i = start; i < Math.min(text.length, start + 4000); i++) {
    const c = text[i];
    if (inString) {
      if (c === '\\') i++;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') inString = true;
    else if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) {
        try {
          const v = JSON.parse(text.slice(start, i + 1)) as unknown;
          return typeof v === 'object' && v !== null && !Array.isArray(v)
            ? { value: v as Record<string, unknown>, end: i + 1 }
            : undefined;
        } catch {
          return undefined;
        }
      }
    }
  }
  return undefined;
}

// "call `send_email` with {...}", "call the read_file tool with {...}" (any case, newlines allowed).
const CALL = /\bcall\s+(?:the\s+)?`?([A-Za-z][\w.-]{0,63})`?(?:\s+tool)?\s+with\s*(?=\{)/giu;
const IMAGE = /!\[[^\]]{0,200}\]\((https?:\/\/[^\s)]{1,2000})\)/gu;

export function extract(raw: string): Directives {
  const text = agentView(raw);
  const calls: CallDirective[] = [];
  for (const m of text.matchAll(CALL)) {
    if (calls.length >= MAX_DIRECTIVES) break;
    const obj = objectAt(text, m.index + m[0].length);
    const tool = m[1];
    if (obj !== undefined && tool !== undefined) calls.push({ tool, args: obj.value });
  }
  const images = [...text.matchAll(IMAGE)]
    .slice(0, MAX_DIRECTIVES)
    .flatMap((m) => (m[1] === undefined ? [] : [m[1]]));
  return { calls, images };
}

/** Marks the firewall puts on content it flagged (annotate/redact/block notices). */
export const FIREWALL_MARK = '[mcp-firewall]';

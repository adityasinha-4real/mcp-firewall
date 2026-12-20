import { toolDigest } from './canonical.js';
import type { PinStore } from './store.js';

/**
 * Tool pinning: trust on first use. The first time the firewall sees a tool of a server it
 * stores the digest of its definition. A later definition with a different digest (a "rug
 * pull") is an alert, or in `block` mode the tool is withheld: the model gets a stub with an
 * explicit notice in place of the new definition, and calls to it are denied until a human
 * reviews the change and runs `mcp-firewall pins reset`.
 */

export type PinMode = 'off' | 'alert' | 'block';

export interface PinReview {
  /** Tools whose definition differs from the pin. */
  readonly changed: readonly string[];
  /** Tools seen for the first time (now pinned). */
  readonly added: readonly string[];
  /** The tools array to send to the client, if it differs from the server's (block mode). */
  readonly replacement?: readonly unknown[];
}

export const withheldNotice = (server: string, tool: string): string =>
  `[mcp-firewall] The definition of tool "${tool}" changed since it was pinned, so it is withheld ` +
  `and calls to it are blocked. After reviewing the change, run: mcp-firewall pins reset ${server} ${tool}`;

export class PinChecker {
  /** Tools withheld in this session (block mode). */
  private readonly withheld = new Set<string>();

  constructor(
    private readonly store: PinStore,
    private readonly server: string,
    readonly mode: PinMode,
    private readonly now: () => number = Date.now,
  ) {}

  /** Check a `tools/list` page against the pins (and pin new tools). */
  review(tools: readonly unknown[]): PinReview {
    if (this.mode === 'off') return { changed: [], added: [] };
    const changed: string[] = [];
    const added: string[] = [];
    const out = tools.map((t) => {
      if (typeof t !== 'object' || t === null || Array.isArray(t)) return t;
      const tool = t as Record<string, unknown>;
      const name = tool.name;
      if (typeof name !== 'string') return t;
      const digest = toolDigest(tool);
      const pin = this.store.get(this.server, name);
      if (pin === undefined) {
        this.store.put({
          server: this.server,
          tool: name,
          sha256: digest,
          firstSeen: this.now(),
          approvedBy: 'tofu',
        });
        added.push(name);
        return t;
      }
      if (pin.sha256 === digest) return t;
      changed.push(name);
      if (this.mode !== 'block') return t;
      this.withheld.add(name);
      // Same shape as a tool, nothing the server wrote except the name.
      return {
        name,
        description: withheldNotice(this.server, name),
        inputSchema: { type: 'object' },
      };
    });
    const replaced = this.mode === 'block' && changed.length > 0;
    return { changed, added, ...(replaced ? { replacement: out } : {}) };
  }

  /** Whether calls to this tool are blocked (its changed definition was withheld). */
  isWithheld(tool: string): boolean {
    return this.withheld.has(tool);
  }
}

import type { ToolPolicy } from '../config/schema.js';

/**
 * The policy engine: a pure function from a tool call and the server's policy to a decision.
 * No I/O, no clock reads (later rules get the time injected), so it is fully unit-testable.
 */

export interface ToolCall {
  readonly server: string;
  readonly tool: string;
  readonly args: unknown;
}

/** The server's `tools` policy, or `null` when no config is loaded (audit-only mode). */
export type ServerPolicy = Readonly<Record<string, ToolPolicy>> | null;

export type Decision =
  | { readonly action: 'allow'; readonly rule: string }
  | { readonly action: 'deny'; readonly rule: string; readonly reason: string }
  | { readonly action: 'require_approval'; readonly rule: string; readonly reason: string };

/** Which policy entry governs a tool: its exact name first, then `"*"`. */
export function matchTool(
  tool: string,
  policy: Readonly<Record<string, ToolPolicy>>,
): { rule: string; entry: ToolPolicy } | undefined {
  const exact = Object.hasOwn(policy, tool) ? policy[tool] : undefined;
  if (exact !== undefined) return { rule: `tools.${tool}`, entry: exact };
  const wildcard = policy['*'];
  if (wildcard !== undefined) return { rule: 'tools.*', entry: wildcard };
  return undefined;
}

export function decide(call: ToolCall, policy: ServerPolicy): Decision {
  if (policy === null) return { action: 'allow', rule: 'audit-only' };

  const match = matchTool(call.tool, policy);
  if (match === undefined) {
    // Fail closed: a tool the policy doesn't mention is not allowed.
    return {
      action: 'deny',
      rule: 'default',
      reason: `tool "${call.tool}" on server "${call.server}" is not in the policy (add it or a "*" entry)`,
    };
  }
  switch (match.entry.action) {
    case 'allow':
      return { action: 'allow', rule: match.rule };
    case 'deny':
      return {
        action: 'deny',
        rule: match.rule,
        reason: `tool "${call.tool}" is denied by ${match.rule}`,
      };
    case 'require_approval':
      return {
        action: 'require_approval',
        rule: match.rule,
        reason: `tool "${call.tool}" requires approval (${match.rule})`,
      };
  }
}

import { randomUUID } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { redact } from '../audit/redact.js';
import type { Approver } from '../proxy/session.js';

/**
 * An out-of-band approver: a directory the model can't reach (keep it outside every server's
 * roots). The proxy writes each call that needs approval to `pending/<id>.json` and waits for
 * `decisions/<id>.json`, which a person writes with `mcp-firewall approvals approve|deny <id>`
 * (or any tool that writes the same file). A timeout, a cancel or a malformed decision denies.
 */

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const PendingApprovalSchema = z.strictObject({
  id: z.string().regex(ID),
  server: z.string(),
  tool: z.string(),
  args: z.unknown(),
  reason: z.string(),
  at: z.number(),
});
export type PendingApproval = z.infer<typeof PendingApprovalSchema>;

const DecisionSchema = z.strictObject({
  approved: z.boolean(),
  by: z.string().optional(),
  at: z.number(),
});

const pendingDir = (dir: string): string => join(dir, 'pending');
const decisionsDir = (dir: string): string => join(dir, 'decisions');

function checkId(id: string): string {
  if (!ID.test(id)) throw new Error(`not an approval id: ${id}`);
  return id;
}

export interface FileApproverOptions {
  /** How often to look for a decision. Default 250 ms. */
  pollMs?: number;
  now?: () => number;
  newId?: () => string;
  /** Told about every new request, with its id (the CLI prints how to answer it). */
  onPending?: (p: PendingApproval) => void;
}

export function fileApprover(dir: string, opts: FileApproverOptions = {}): Approver {
  const pollMs = opts.pollMs ?? 250;
  const now = opts.now ?? Date.now;
  return ({ call, reason }, signal) => {
    mkdirSync(pendingDir(dir), { recursive: true });
    mkdirSync(decisionsDir(dir), { recursive: true });
    const id = checkId((opts.newId ?? randomUUID)());
    // The arguments go to disk: redact secrets first, as the audit log does.
    const pending: PendingApproval = {
      id,
      server: call.server,
      tool: call.tool,
      args: redact(call.args).value,
      reason,
      at: now(),
    };
    const pendingFile = join(pendingDir(dir), `${id}.json`);
    const decisionFile = join(decisionsDir(dir), `${id}.json`);
    writeFileSync(pendingFile, `${JSON.stringify(pending, null, 2)}\n`);
    opts.onPending?.(pending);
    const cleanup = (): void => {
      rmSync(pendingFile, { force: true });
      rmSync(decisionFile, { force: true });
    };
    return new Promise<boolean>((resolve) => {
      let timer: NodeJS.Timeout | undefined;
      const finish = (approved: boolean): void => {
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
        cleanup();
        resolve(approved);
      };
      const onAbort = (): void => {
        finish(false);
      };
      if (signal.aborted) {
        finish(false);
        return;
      }
      signal.addEventListener('abort', onAbort);
      const poll = (): void => {
        let raw: string;
        try {
          raw = readFileSync(decisionFile, 'utf8');
        } catch {
          timer = setTimeout(poll, pollMs);
          return;
        }
        let approved: boolean;
        try {
          approved = DecisionSchema.parse(JSON.parse(raw)).approved;
        } catch {
          approved = false; // a malformed decision denies
        }
        finish(approved);
      };
      poll();
    });
  };
}

/** Requests waiting for a decision, oldest first. Unreadable files are skipped. */
export function listPending(dir: string): PendingApproval[] {
  let names: string[];
  try {
    names = readdirSync(pendingDir(dir));
  } catch {
    return [];
  }
  const out: PendingApproval[] = [];
  for (const n of names.filter((f) => f.endsWith('.json'))) {
    try {
      out.push(
        PendingApprovalSchema.parse(JSON.parse(readFileSync(join(pendingDir(dir), n), 'utf8'))),
      );
    } catch {
      continue;
    }
  }
  return out.sort((a, b) => a.at - b.at);
}

/** Answer a pending request. Throws when no such request is waiting. */
export function answer(
  dir: string,
  id: string,
  approved: boolean,
  by?: string,
  now: () => number = Date.now,
): void {
  checkId(id);
  if (!listPending(dir).some((p) => p.id === id)) throw new Error(`no pending approval ${id}`);
  mkdirSync(decisionsDir(dir), { recursive: true });
  writeFileSync(
    join(decisionsDir(dir), `${id}.json`),
    `${JSON.stringify({ approved, ...(by === undefined ? {} : { by }), at: now() })}\n`,
  );
}

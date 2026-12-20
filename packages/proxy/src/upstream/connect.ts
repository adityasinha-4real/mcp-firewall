import type { Readable, Writable } from 'node:stream';
import { HttpUpstream } from '../transport/http.js';
import { exited, spawnUpstream, stopUpstream, type UpstreamSpec } from './spawn.js';

/** Where an upstream lives: a process we spawn (stdio) or a Streamable HTTP endpoint. */
export type UpstreamTarget =
  | { kind: 'spawn'; spec: UpstreamSpec }
  | { kind: 'http'; url: string; headers: Readonly<Record<string, string>> };

/** A connected upstream, whatever its transport. */
export interface Connected {
  /** The server's lines. */
  readonly input: Readable;
  /** Lines to the server. */
  readonly output: Writable;
  /** Resolves with a message if the upstream could not be started at all. */
  readonly failed: Promise<string>;
  /** Resolves when the upstream is gone, with its exit status. */
  readonly done: Promise<{ code: number | null; signal: string | null }>;
  /** Shut it down (stdio: the spec's close, TERM, KILL sequence; HTTP: DELETE the session). */
  stop(graceMs?: number): Promise<void>;
}

export function connectUpstream(target: UpstreamTarget, log: (msg: string) => void): Connected {
  if (target.kind === 'http') {
    const up = new HttpUpstream({ url: target.url, headers: target.headers, log });
    const done = new Promise<{ code: number | null; signal: string | null }>((resolve) => {
      up.input.once('end', () => {
        resolve({ code: 0, signal: null });
      });
    });
    return {
      input: up.input,
      output: up.output,
      failed: new Promise<string>(() => undefined),
      done,
      stop: () => up.close(),
    };
  }
  const child = spawnUpstream(target.spec);
  const failed = new Promise<string>((resolve) => {
    child.once('error', (err) => {
      resolve(err.message);
    });
  });
  return {
    input: child.stdout,
    output: child.stdin,
    failed,
    done: exited(child),
    stop: (graceMs) => stopUpstream(child, graceMs === undefined ? {} : { graceMs }),
  };
}

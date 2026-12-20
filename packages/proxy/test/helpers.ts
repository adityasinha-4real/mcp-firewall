import type { Readable } from 'node:stream';
import { readLines } from '../src/transport/stdio.js';

/** Reads newline-delimited messages from a stream, one at a time. */
export class LineReader {
  private readonly lines: string[] = [];
  private readonly waiters: ((line: string | undefined) => void)[] = [];
  private ended = false;

  constructor(stream: Readable) {
    void (async () => {
      for await (const ev of readLines(stream)) {
        if (!('line' in ev)) continue;
        const waiter = this.waiters.shift();
        if (waiter) waiter(ev.line);
        else this.lines.push(ev.line);
      }
      this.ended = true;
      for (const w of this.waiters.splice(0)) w(undefined);
    })();
  }

  /** The next raw line; rejects after `ms` if none arrives. */
  nextLine(ms = 2000): Promise<string> {
    const queued = this.lines.shift();
    if (queued !== undefined) return Promise.resolve(queued);
    if (this.ended) return Promise.reject(new Error('stream ended'));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error('timed out waiting for a line'));
      }, ms);
      this.waiters.push((line) => {
        clearTimeout(timer);
        if (line === undefined) reject(new Error('stream ended'));
        else resolve(line);
      });
    });
  }

  async next(ms?: number): Promise<Record<string, unknown>> {
    return JSON.parse(await this.nextLine(ms)) as Record<string, unknown>;
  }

  /** Resolves true if nothing arrives within `ms`. */
  async silentFor(ms: number): Promise<boolean> {
    try {
      await this.nextLine(ms);
      return false;
    } catch {
      return true;
    }
  }
}

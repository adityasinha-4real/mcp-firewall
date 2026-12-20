import { once } from 'node:events';
import type { Readable, Writable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';

/**
 * MCP stdio framing: one JSON-RPC message per line, no embedded newlines, UTF-8.
 *
 * `readLines` is an async generator, so a slow consumer pauses the source stream (backpressure).
 * `LineWriter` serializes writes from several producers and waits for `drain`.
 */

/** 64 Mi characters: room for a large `resources/read` blob, but bounded. */
export const DEFAULT_MAX_LINE_CHARS = 64 * 1024 * 1024;

export type LineEvent = { line: string } | { oversized: number };

export async function* readLines(
  source: Readable,
  maxLineChars: number = DEFAULT_MAX_LINE_CHARS,
): AsyncGenerator<LineEvent> {
  const decoder = new StringDecoder('utf8');
  let buf = '';
  let discarding = 0; // > 0 while skipping the rest of an oversized line

  function* drain(text: string): Generator<LineEvent> {
    buf += text;
    let nl: number;
    while ((nl = buf.indexOf('\n')) !== -1) {
      const raw = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      if (discarding > 0) {
        yield { oversized: discarding + raw.length };
        discarding = 0;
        continue;
      }
      if (raw.length > maxLineChars) {
        yield { oversized: raw.length };
        continue;
      }
      const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
      if (line.trim() !== '') yield { line };
    }
    if (buf.length > maxLineChars) {
      discarding += buf.length;
      buf = '';
    }
  }

  for await (const chunk of source) {
    yield* drain(typeof chunk === 'string' ? chunk : decoder.write(chunk as Buffer));
  }
  yield* drain(decoder.end());
  // A final line without a trailing newline still counts as a message.
  if (discarding > 0) {
    yield { oversized: discarding + buf.length };
  } else if (buf.trim() !== '') {
    yield { line: buf.endsWith('\r') ? buf.slice(0, -1) : buf };
  }
}

export class LineWriter {
  private tail: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(private readonly sink: Writable) {
    sink.on('error', () => {
      this.closed = true;
    });
    sink.on('close', () => {
      this.closed = true;
    });
  }

  /** Queue one message. Resolves once it is buffered; never rejects (a closed sink drops it). */
  write(line: string): Promise<void> {
    if (line.includes('\n')) {
      throw new Error('a stdio message must not contain a newline');
    }
    const next = this.tail.then(async () => {
      if (this.closed || this.sink.writableEnded || this.sink.destroyed) return;
      if (!this.sink.write(`${line}\n`)) {
        await Promise.race([
          once(this.sink, 'drain'),
          once(this.sink, 'close'),
          once(this.sink, 'error'),
        ]).catch(() => undefined);
      }
    });
    this.tail = next;
    return next;
  }

  /** Wait until every queued write has been handed to the OS. Writes nothing itself. */
  async flush(): Promise<void> {
    await this.tail;
    if (this.closed || this.sink.writableEnded || this.sink.destroyed) return;
    await new Promise<void>((resolve) => {
      this.sink.write('', () => {
        resolve();
      });
    });
  }

  /** Flush queued writes, then end the sink. */
  async end(): Promise<void> {
    await this.tail;
    if (!this.closed && !this.sink.writableEnded) this.sink.end();
  }
}

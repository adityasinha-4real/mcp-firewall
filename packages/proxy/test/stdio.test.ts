import { PassThrough, Readable, Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { LineWriter, readLines, type LineEvent } from '../src/transport/stdio.js';

async function collect(chunks: (string | Buffer)[], max?: number): Promise<LineEvent[]> {
  const out: LineEvent[] = [];
  for await (const ev of readLines(Readable.from(chunks, { objectMode: false }), max)) out.push(ev);
  return out;
}

describe('readLines', () => {
  it('splits messages across and within chunks', async () => {
    expect(await collect(['{"a":1}\n{"b"', ':2}\n{"c":3}\n'])).toEqual([
      { line: '{"a":1}' },
      { line: '{"b":2}' },
      { line: '{"c":3}' },
    ]);
  });

  it('strips CRLF and skips blank lines', async () => {
    expect(await collect(['{"a":1}\r\n\r\n  \n{"b":2}\n'])).toEqual([
      { line: '{"a":1}' },
      { line: '{"b":2}' },
    ]);
  });

  it('keeps a multi-byte character split across chunks intact', async () => {
    const bytes = Buffer.from('{"t":"héllo 🔥"}\n', 'utf8');
    const cut = bytes.indexOf(0xf0) + 2; // inside the 4-byte emoji
    expect(await collect([bytes.subarray(0, cut), bytes.subarray(cut)])).toEqual([
      { line: '{"t":"héllo 🔥"}' },
    ]);
  });

  it('emits a final line that has no trailing newline', async () => {
    expect(await collect(['{"a":1}\n{"b":2}'])).toEqual([{ line: '{"a":1}' }, { line: '{"b":2}' }]);
  });

  it('reports an oversized line once and recovers on the next line', async () => {
    const events = await collect(['x'.repeat(6), 'x'.repeat(6), 'x\n{"ok":1}\n'], 10);
    expect(events).toEqual([{ oversized: 13 }, { line: '{"ok":1}' }]);
  });

  it('reports a complete oversized line', async () => {
    expect(await collect(['x'.repeat(20) + '\n{"ok":1}\n'], 10)).toEqual([
      { oversized: 20 },
      { line: '{"ok":1}' },
    ]);
  });
});

describe('LineWriter', () => {
  it('refuses a message containing a newline', () => {
    expect(() => new LineWriter(new PassThrough()).write('a\nb')).toThrow(/newline/);
  });

  it('waits for drain and keeps order under backpressure', async () => {
    const received: string[] = [];
    const slow = new Writable({
      highWaterMark: 4,
      write(chunk: Buffer, _enc, cb) {
        received.push(chunk.toString());
        setTimeout(cb, 2);
      },
    });
    const writer = new LineWriter(slow);
    const writes = Array.from({ length: 20 }, (_, i) => writer.write(`{"n":${i}}`));
    await Promise.all(writes);
    await writer.end();
    expect(received.join('')).toBe(Array.from({ length: 20 }, (_, i) => `{"n":${i}}\n`).join(''));
  });

  it('drops writes after the sink closes instead of throwing', async () => {
    const sink = new PassThrough();
    const writer = new LineWriter(sink);
    sink.destroy();
    await expect(writer.write('{"a":1}')).resolves.toBeUndefined();
  });
});

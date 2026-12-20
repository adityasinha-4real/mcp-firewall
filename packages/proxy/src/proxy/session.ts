import type { Readable, Writable } from 'node:stream';
import { Router, type PendingRequest, type Side } from '../protocol/router.js';
import {
  CancelledParamsSchema,
  INVALID_REQUEST,
  ProgressParamsSchema,
  classifyLine,
  errorResponse,
  progressTokenOf,
  toolNameOf,
  type Message,
} from '../protocol/schemas.js';
import { DEFAULT_MAX_LINE_CHARS, LineWriter, readLines } from '../transport/stdio.js';

/** JSON-RPC "internal error", used when the upstream answers with something unparseable. */
export const INTERNAL_ERROR = -32603;

export interface ProxyEvent {
  /** Who sent the line. */
  readonly from: Side;
  /** The line exactly as received. Not redacted: the audit logger must redact before storing. */
  readonly raw: string;
  /** Classified messages (more than one for a legacy batch); empty when rejected. */
  readonly messages: readonly Message[];
  /** The request each message relates to (a response's request, a cancel's target...). */
  readonly related: readonly (PendingRequest | undefined)[];
  readonly action: 'forwarded' | 'rejected';
  readonly reason?: string;
  readonly at: number;
}

export interface SessionOptions {
  /** The MCP client: we read its requests from `input` and write to `output` (our stdout). */
  client: { input: Readable; output: Writable };
  /** The upstream server: `input` is its stdout, `output` its stdin. */
  upstream: { input: Readable; output: Writable };
  log?: (msg: string) => void;
  onEvent?: (event: ProxyEvent) => void;
  now?: () => number;
  maxLineChars?: number;
  /** End `client.output` when the upstream closes. Off for process.stdout. */
  endClientOutput?: boolean;
}

/**
 * A transparent stdio proxy session.
 *
 * Every line is validated, and ids are tracked in both directions. The original bytes are
 * forwarded unchanged: the proxy never re-serializes a message it passes through, so ids, field
 * order and unknown fields arrive exactly as sent. Lines it cannot validate are not forwarded
 * (fail closed); the sender gets a JSON-RPC error when one is owed.
 */
export class ProxySession {
  readonly router: Router;
  private readonly toClient: LineWriter;
  private readonly toServer: LineWriter;
  private readonly log: (msg: string) => void;
  private readonly now: () => number;
  private readonly maxLineChars: number;
  private clientDone?: Promise<void>;
  private serverDone?: Promise<void>;

  constructor(private readonly opts: SessionOptions) {
    this.now = opts.now ?? Date.now;
    this.router = new Router(this.now);
    this.toClient = new LineWriter(opts.client.output);
    this.toServer = new LineWriter(opts.upstream.output);
    this.log = opts.log ?? (() => undefined);
    this.maxLineChars = opts.maxLineChars ?? DEFAULT_MAX_LINE_CHARS;
  }

  /** Start both pumps. */
  start(): { clientDone: Promise<void>; serverDone: Promise<void> } {
    this.clientDone ??= this.pumpClient();
    this.serverDone ??= this.pumpServer();
    return { clientDone: this.clientDone, serverDone: this.serverDone };
  }

  /** Flush everything queued for the client. */
  async flush(): Promise<void> {
    await this.toClient.flush();
  }

  private async pumpClient(): Promise<void> {
    try {
      for await (const ev of readLines(this.opts.client.input, this.maxLineChars)) {
        if ('oversized' in ev) {
          this.emitRejected('client', '', `message of ${ev.oversized} chars exceeds the limit`);
          await this.toClient.write(errorResponse(null, INVALID_REQUEST, 'Message too large'));
          continue;
        }
        await this.fromClient(ev.line);
      }
    } catch (err) {
      this.log(`client stream error: ${String(err)}`);
    } finally {
      // Client closed its side: close the upstream's stdin, as the spec's shutdown sequence asks.
      await this.toServer.end();
    }
  }

  private async pumpServer(): Promise<void> {
    try {
      for await (const ev of readLines(this.opts.upstream.input, this.maxLineChars)) {
        if ('oversized' in ev) {
          this.log(`dropped an upstream message of ${ev.oversized} chars (over the limit)`);
          this.emitRejected('server', '', 'message exceeds the size limit');
          continue;
        }
        await this.fromServer(ev.line);
      }
    } catch (err) {
      this.log(`upstream stream error: ${String(err)}`);
    } finally {
      if (this.opts.endClientOutput ?? true) {
        await this.toClient.end();
      }
    }
  }

  private async fromClient(line: string): Promise<void> {
    const c = classifyLine(line);
    if (!c.ok) {
      this.log(`rejected a client message (${line.length} chars): ${c.reason}`);
      this.emitRejected('client', line, c.reason);
      const message = c.code === -32700 ? 'Parse error' : `Invalid Request: ${c.reason}`;
      await this.toClient.write(errorResponse(c.id, c.code, message));
      return;
    }
    this.emitForwarded('client', line, c.messages);
    await this.toServer.write(line);
  }

  private async fromServer(line: string): Promise<void> {
    const c = classifyLine(line);
    if (!c.ok) {
      // Never log the content: it is untrusted and may carry secrets.
      this.log(`dropped an invalid upstream message (${line.length} chars): ${c.reason}`);
      this.emitRejected('server', line, c.reason);
      // If it was meant to answer a client request, answer it so the client doesn't hang.
      if (c.id !== null) {
        const pending = this.router.resolveResponse('server', c.id);
        if (pending !== undefined) {
          await this.toClient.write(
            errorResponse(c.id, INTERNAL_ERROR, 'mcp-firewall: upstream sent an invalid response'),
          );
        }
      }
      return;
    }
    this.emitForwarded('server', line, c.messages);
    await this.toClient.write(line);
  }

  /** Update the router for each message and report what it relates to. */
  private track(from: Side, messages: readonly Message[]): (PendingRequest | undefined)[] {
    return messages.map((m) => {
      switch (m.kind) {
        case 'request': {
          const progressToken = progressTokenOf(m.message);
          const tool = toolNameOf(m.message);
          const replaced = this.router.trackRequest(from, m.message.id, m.message.method, {
            ...(progressToken === undefined ? {} : { progressToken }),
            ...(tool === undefined ? {} : { tool }),
          });
          if (replaced !== undefined) {
            this.log(`${from} reused in-flight request id ${JSON.stringify(m.message.id)}`);
          }
          return undefined;
        }
        case 'result':
          return this.router.resolveResponse(from, m.message.id);
        case 'error':
          return m.message.id === null
            ? undefined
            : this.router.resolveResponse(from, m.message.id);
        case 'notification': {
          if (m.message.method === 'notifications/cancelled') {
            const p = CancelledParamsSchema.safeParse(m.message.params);
            return p.success ? this.router.cancel(from, p.data.requestId) : undefined;
          }
          if (m.message.method === 'notifications/progress') {
            const p = ProgressParamsSchema.safeParse(m.message.params);
            return p.success ? this.router.progressFor(from, p.data.progressToken) : undefined;
          }
          return undefined;
        }
      }
    });
  }

  private emitForwarded(from: Side, raw: string, messages: readonly Message[]): void {
    const related = this.track(from, messages);
    this.opts.onEvent?.({ from, raw, messages, related, action: 'forwarded', at: this.now() });
  }

  private emitRejected(from: Side, raw: string, reason: string): void {
    this.opts.onEvent?.({
      from,
      raw,
      messages: [],
      related: [],
      action: 'rejected',
      reason,
      at: this.now(),
    });
  }
}

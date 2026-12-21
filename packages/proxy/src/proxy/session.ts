import type { Readable, Writable } from 'node:stream';
import { blockedToolResult, blockedToolResultValue, isStatelessRequest } from '../actions/apply.js';
import type { Decision, ToolCall } from '../policy/engine.js';
import {
  SCANNED_SERVER_REQUESTS,
  type Detection,
  type Inspector,
  type Outcome,
  type ServerRequestMethod,
} from '../inbound/inspect.js';
import type { PinChecker } from '../pinning/pins.js';
import { Router, type PendingRequest, type Side } from '../protocol/router.js';
import {
  CancelledParamsSchema,
  INVALID_REQUEST,
  ProgressParamsSchema,
  classifyLine,
  errorResponse,
  progressTokenOf,
  toolNameOf,
  type JsonRpcRequest,
  type Message,
  type RequestId,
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
  /**
   * `forwarded`: passed on unchanged. `rejected`: invalid, not forwarded. `blocked`: a policy
   * decision stopped it and the firewall answered. `handled`: consumed by the firewall (a cancel
   * for a call still waiting for approval, which the upstream never saw). `redacted`: forwarded
   * with content replaced by an explicit notice (a withheld tool definition, a redacted
   * injection); `raw` is what arrived. `annotated`: forwarded with a warning added. A server
   * result is `blocked` when the detector replaced all of it.
   */
  readonly action: 'forwarded' | 'rejected' | 'blocked' | 'handled' | 'redacted' | 'annotated';
  readonly reason?: string;
  /** The policy decision for a `tools/call` (one per message; undefined for other messages). */
  readonly decisions?: readonly (Decision | undefined)[];
  /** Detector verdicts on a server line, by message index (`message`). */
  readonly detections?: readonly (Detection & { readonly message: number })[];
  readonly at: number;
}

/** Asks a human whether a call may run. Must honour `signal` (cancel or timeout). */
export type Approver = (
  request: { call: ToolCall; reason: string },
  signal: AbortSignal,
) => Promise<boolean>;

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
  /** Server name, for policy decisions and messages. */
  server?: string;
  /** Policy for `tools/call`. Without one, every call is forwarded (audit-only). */
  policy?: (call: ToolCall) => Decision;
  /** Without an approver, `require_approval` denies (fail closed). */
  approver?: Approver;
  /** Deny an approval that takes longer than this. Default 120 s. */
  approvalTimeoutMs?: number;
  /** Tool pinning for `tools/list` results. */
  pins?: PinChecker;
  /** Prompt-injection detection on results (tools/call, resources/read, prompts/get, tools/list). */
  inspector?: Inspector;
}

const INSPECTED = new Set(['tools/call', 'resources/read', 'prompts/get', 'tools/list']);
/** Errors whose message reaches the model (M8). */
const ERRORS_INSPECTED = new Set(['tools/call', 'resources/read', 'prompts/get']);
const SEVERITY = { forwarded: 0, annotated: 1, redacted: 2, blocked: 3 } as const;

const idKey = (id: RequestId): string => `${typeof id}:${String(id)}`;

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
  /** inputSchema of each tool, from the `tools/list` results seen so far. */
  private readonly toolSchemas = new Map<string, unknown>();
  /** Tools whose definitions the detector withheld from the last listing. */
  private readonly detectorWithheld = new Set<string>();
  /** tools/call requests waiting for a human, by request id. */
  private readonly awaitingApproval = new Map<string, AbortController>();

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
    const gated =
      this.opts.policy !== undefined ||
      this.opts.pins !== undefined ||
      this.opts.inspector !== undefined;
    if (gated && c.messages.some(isToolCall)) {
      await this.gate(line, c.messages, c.batch);
      return;
    }
    if (c.messages.length === 1 && this.consumeCancel(line, c.messages[0])) return;
    this.emitForwarded('client', line, c.messages);
    await this.toServer.write(line);
  }

  private decideCall(request: JsonRpcRequest): Decision {
    const policy = this.opts.policy;
    const params = request.params;
    const args =
      typeof params === 'object' && !Array.isArray(params) ? params.arguments : undefined;
    const tool = typeof params === 'object' && !Array.isArray(params) ? params.name : undefined;
    if (typeof tool !== 'string') {
      return policy === undefined
        ? { action: 'allow', rule: 'audit-only' }
        : { action: 'deny', rule: 'protocol', reason: 'tools/call without a tool name' };
    }
    if (this.opts.pins?.isWithheld(tool) === true) {
      return {
        action: 'deny',
        rule: 'pinning',
        reason: `the definition of tool "${tool}" changed since it was pinned; review it, then run: mcp-firewall pins reset ${this.opts.server ?? 'upstream'} ${tool}`,
      };
    }
    if (this.detectorWithheld.has(tool)) {
      return {
        action: 'deny',
        rule: 'detector',
        reason: `the definition of tool "${tool}" was flagged as prompt injection and withheld`,
      };
    }
    if (policy === undefined) return { action: 'allow', rule: 'audit-only' };
    const inputSchema = this.toolSchemas.get(tool);
    return policy({
      server: this.opts.server ?? 'upstream',
      tool,
      args,
      ...(inputSchema === undefined ? {} : { inputSchema }),
    });
  }

  /** Apply the policy to a line containing at least one tools/call. */
  private async gate(line: string, messages: readonly Message[], batch: boolean): Promise<void> {
    const decisions = messages.map((m) => (isToolCall(m) ? this.decideCall(m.message) : undefined));

    if (batch) {
      if (decisions.every((d) => d === undefined || d.action === 'allow')) {
        this.emitForwarded('client', line, messages, decisions);
        await this.toServer.write(line);
        return;
      }
      // The original bytes can't be split, so a batch with a blocked call is refused whole.
      const replies = messages.flatMap((m, i) => {
        if (m.kind !== 'request') return [];
        const d = decisions[i];
        if (d !== undefined) {
          const why = d.action === 'allow' ? 'batch contained a blocked tool call' : d.reason;
          return [blockedToolResultValue(m.message.id, why, isStatelessRequest(m.message))];
        }
        return [
          JSON.parse(
            errorResponse(
              m.message.id,
              INVALID_REQUEST,
              'mcp-firewall: batch rejected because it contained a blocked tool call',
            ),
          ) as unknown,
        ];
      });
      this.emit(
        'client',
        line,
        messages,
        'blocked',
        decisions,
        'batch contained a blocked tool call',
      );
      if (replies.length > 0) await this.toClient.write(JSON.stringify(replies));
      return;
    }

    const m = messages[0];
    const decision = decisions[0];
    if (m === undefined || m.kind !== 'request' || decision === undefined) return;
    switch (decision.action) {
      case 'allow':
        this.emitForwarded('client', line, messages, decisions);
        await this.toServer.write(line);
        return;
      case 'deny':
        this.emit('client', line, messages, 'blocked', decisions, decision.reason);
        await this.toClient.write(blockedToolResult(m.message, decision.reason));
        return;
      case 'require_approval':
        // Don't hold up the rest of the traffic while a human decides.
        void this.awaitApproval(line, m.message, messages, decision);
        return;
    }
  }

  private async awaitApproval(
    line: string,
    request: JsonRpcRequest,
    messages: readonly Message[],
    decision: Extract<Decision, { action: 'require_approval' }>,
  ): Promise<void> {
    const approver = this.opts.approver;
    if (approver === undefined) {
      const reason = `${decision.reason}, but no approver is configured`;
      this.emit('client', line, messages, 'blocked', [decision], reason);
      await this.toClient.write(blockedToolResult(request, reason));
      return;
    }

    const controller = new AbortController();
    const key = idKey(request.id);
    this.awaitingApproval.set(key, controller);
    const timeoutMs = this.opts.approvalTimeoutMs ?? 120_000;
    let timer: NodeJS.Timeout | undefined;
    const timedOut = new Promise<'timeout'>((resolve) => {
      timer = setTimeout(() => {
        resolve('timeout');
      }, timeoutMs);
    });
    const params = request.params;
    const call: ToolCall = {
      server: this.opts.server ?? 'upstream',
      tool: typeof params === 'object' && !Array.isArray(params) ? String(params.name) : '',
      args: typeof params === 'object' && !Array.isArray(params) ? params.arguments : undefined,
    };

    // A cancel ends the wait even if the approver ignores its signal.
    const cancelled = new Promise<'cancelled'>((resolve) => {
      controller.signal.addEventListener('abort', () => {
        resolve('cancelled');
      });
    });

    let outcome: boolean | 'timeout' | 'error' | 'cancelled';
    try {
      outcome = await Promise.race([
        approver({ call, reason: decision.reason }, controller.signal),
        timedOut,
        cancelled,
      ]);
    } catch (err) {
      this.log(`approver failed: ${String(err)}`);
      outcome = 'error';
    } finally {
      clearTimeout(timer);
      this.awaitingApproval.delete(key);
    }

    if (outcome === 'cancelled' || (controller.signal.aborted && outcome !== 'timeout')) {
      // The client cancelled while waiting: per the spec, send nothing back.
      this.emit(
        'client',
        line,
        messages,
        'blocked',
        [decision],
        'cancelled by the client while awaiting approval',
      );
      return;
    }
    if (outcome === true) {
      const approved: Decision = { action: 'allow', rule: `${decision.rule} (approved)` };
      this.emitForwarded('client', line, messages, [approved]);
      await this.toServer.write(line);
      return;
    }
    if (outcome === 'timeout') controller.abort();
    const why =
      outcome === 'timeout'
        ? `approval timed out after ${timeoutMs} ms`
        : outcome === 'error'
          ? 'the approver failed'
          : 'approval denied';
    const reason = `${decision.reason}: ${why}`;
    this.emit('client', line, messages, 'blocked', [decision], reason);
    await this.toClient.write(blockedToolResult(request, reason));
  }

  /** A cancel for a call still awaiting approval: abort the approval, don't forward. */
  private consumeCancel(line: string, m: Message | undefined): boolean {
    if (m?.kind !== 'notification' || m.message.method !== 'notifications/cancelled') return false;
    const p = CancelledParamsSchema.safeParse(m.message.params);
    if (!p.success) return false;
    const controller = this.awaitingApproval.get(idKey(p.data.requestId));
    if (controller === undefined) return false;
    controller.abort();
    this.emit('client', line, [m], 'handled', undefined, 'cancelled a call awaiting approval');
    return true;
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
    const related = this.track('server', c.messages);
    this.learnTools(c.messages, related);
    const pinned = this.reviewPins(line, c.messages, related, c.batch);
    const inspected = await this.inspect(pinned.out, c.messages, related, c.batch);
    const screened = await this.screenRequests(inspected.out, c.messages, c.batch);
    let action: keyof typeof SEVERITY = pinned.out === line ? 'forwarded' : 'redacted';
    if (SEVERITY[inspected.action] > SEVERITY[action]) action = inspected.action;
    if (SEVERITY[screened.action] > SEVERITY[action]) action = screened.action;
    const reasons = [pinned.reason, inspected.reason, screened.reason].filter(
      (r) => r !== undefined,
    );
    const detections = [...inspected.detections, ...screened.detections];
    this.opts.onEvent?.({
      from: 'server',
      raw: line,
      messages: c.messages,
      related,
      action,
      ...(reasons.length === 0 ? {} : { reason: reasons.join('; ') }),
      ...(detections.length === 0 ? {} : { detections }),
      at: this.now(),
    });
    for (const reply of screened.replies) await this.toServer.write(reply);
    if (screened.out !== undefined) await this.toClient.write(screened.out);
  }

  /**
   * Scan the server-initiated requests in a line (`SCANNED_SERVER_REQUESTS`). An annotated
   * request is rewritten in place; a blocked one is answered here (`replies`, to the server) and
   * removed from what the client gets. `out` is undefined when nothing is left to forward.
   */
  private async screenRequests(
    line: string,
    messages: readonly Message[],
    batch: boolean,
  ): Promise<{
    out: string | undefined;
    replies: string[];
    action: 'forwarded' | 'annotated' | 'blocked';
    reason?: string;
    detections: (Detection & { message: number })[];
  }> {
    const inspector = this.opts.inspector;
    const targets = messages.flatMap((m, i) =>
      m.kind === 'request' && SCANNED_SERVER_REQUESTS.has(m.message.method)
        ? [{ i, method: m.message.method as ServerRequestMethod, id: m.message.id }]
        : [],
    );
    if (inspector === undefined || targets.length === 0)
      return { out: line, replies: [], action: 'forwarded', detections: [] };

    const parsed = JSON.parse(line) as unknown;
    const elements = (batch ? parsed : [parsed]) as Record<string, unknown>[];
    const outcomes = await Promise.all(
      targets.map(async ({ i, method }) => inspector.inspectRequest(method, elements[i]?.params)),
    );
    let action: 'forwarded' | 'annotated' | 'blocked' = 'forwarded';
    const replies: string[] = [];
    const reasons: string[] = [];
    const detections: (Detection & { message: number })[] = [];
    const dropped = new Set<number>();
    let changed = false;
    for (const [k, o] of outcomes.entries()) {
      const t = targets[k];
      if (t === undefined) continue;
      for (const d of o.detections ?? []) detections.push({ ...d, message: t.i });
      if (o.reason !== undefined) reasons.push(o.reason);
      if (o.reply !== undefined) {
        replies.push(JSON.stringify({ jsonrpc: '2.0', id: t.id, ...o.reply }));
        // Answered here: the client never sees it, so it is no longer pending.
        this.router.resolveResponse('client', t.id);
        dropped.add(t.i);
        action = 'blocked';
        this.log(`WARNING ${o.reason ?? 'blocked a server request'}`);
      } else if (o.result !== undefined) {
        const el = elements[t.i];
        if (el !== undefined) el.params = o.result;
        changed = true;
        if (action === 'forwarded') action = 'annotated';
        this.log(`WARNING ${o.reason ?? 'annotated a server request'}`);
      }
    }
    const kept = elements.filter((_, i) => !dropped.has(i));
    const out =
      kept.length === 0
        ? undefined
        : dropped.size === 0 && !changed
          ? line
          : JSON.stringify(batch ? kept : kept[0]);
    return {
      out,
      replies,
      action,
      ...(reasons.length === 0 ? {} : { reason: reasons.join('; ') }),
      detections,
    };
  }

  /**
   * Run the detector on the results in a line. Returns the line to send: unchanged, or with the
   * affected results replaced (same ids; in a batch, only those elements change).
   */
  private async inspect(
    line: string,
    messages: readonly Message[],
    related: readonly (PendingRequest | undefined)[],
    batch: boolean,
  ): Promise<{
    out: string;
    action: 'forwarded' | 'annotated' | 'redacted' | 'blocked';
    reason?: string;
    detections: (Detection & { message: number })[];
  }> {
    const inspector = this.opts.inspector;
    const targets = messages.flatMap((m, i) => {
      const method = related[i]?.method;
      if (m.kind === 'result' && method !== undefined && INSPECTED.has(method))
        return [{ i, method, tool: related[i]?.tool, error: false }];
      if (m.kind === 'error' && method !== undefined && ERRORS_INSPECTED.has(method))
        return [{ i, method, tool: related[i]?.tool, error: true }];
      return [];
    });
    if (inspector === undefined || targets.length === 0)
      return { out: line, action: 'forwarded', detections: [] };

    const parsed = JSON.parse(line) as unknown;
    const elements = (batch ? parsed : [parsed]) as {
      result: Record<string, unknown>;
      error?: unknown;
    }[];
    const outcomes = await Promise.all(
      targets.map(async ({ i, method, tool, error }): Promise<Outcome | undefined> => {
        const el = elements[i];
        if (el === undefined) return undefined;
        if (error) {
          const o = await inspector.inspectError(
            method as 'tools/call' | 'resources/read' | 'prompts/get',
            el.error,
            tool,
          );
          if (o.result !== undefined) el.error = o.result;
          return o;
        }
        if (method === 'tools/list') {
          const tools = el.result.tools;
          if (!Array.isArray(tools)) return undefined;
          const o = await inspector.inspectTools(
            tools as unknown[],
            (name) => this.opts.pins?.isWithheld(name) === true,
          );
          for (const name of o.cleared ?? []) this.detectorWithheld.delete(name);
          for (const name of o.withheld ?? []) this.detectorWithheld.add(name);
          if (o.result !== undefined) el.result.tools = o.result;
          return o;
        }
        const o = await inspector.inspectResult(
          method as 'tools/call' | 'resources/read' | 'prompts/get',
          el.result,
          tool,
        );
        if (o.result !== undefined) el.result = o.result as Record<string, unknown>;
        return o;
      }),
    );

    let action: 'forwarded' | 'annotated' | 'redacted' | 'blocked' = 'forwarded';
    const reasons: string[] = [];
    const detections: (Detection & { message: number })[] = [];
    outcomes.forEach((o, k) => {
      if (o === undefined) return;
      const message = targets[k]?.i ?? 0;
      for (const d of o.detections ?? []) detections.push({ ...d, message });
      if (o.reason !== undefined) reasons.push(o.reason);
      if (o.result === undefined) return;
      const isList = targets[k]?.method === 'tools/list';
      const a =
        o.action === 'annotate'
          ? 'annotated'
          : o.action === 'block' && !isList
            ? 'blocked'
            : 'redacted';
      if (SEVERITY[a] > SEVERITY[action]) action = a;
      this.log(`WARNING ${o.reason ?? 'detector rewrote a result'}`);
    });
    return {
      out: outcomes.some((o) => o?.result !== undefined) ? JSON.stringify(parsed) : line,
      action,
      ...(reasons.length === 0 ? {} : { reason: reasons.join('; ') }),
      detections,
    };
  }

  /**
   * Check `tools/list` results against the pins. Returns the line to send: the original bytes,
   * or (block mode, a definition changed) the same message with the changed tools withheld.
   */
  private reviewPins(
    line: string,
    messages: readonly Message[],
    related: readonly (PendingRequest | undefined)[],
    batch: boolean,
  ): { out: string; reason?: string } {
    const pins = this.opts.pins;
    if (pins === undefined || pins.mode === 'off') return { out: line };
    const changed: string[] = [];
    const replacements = new Map<number, readonly unknown[]>();
    messages.forEach((m, i) => {
      if (m.kind !== 'result' || related[i]?.method !== 'tools/list') return;
      const tools = m.message.result.tools;
      if (!Array.isArray(tools)) return;
      const review = pins.review(tools as unknown[]);
      changed.push(...review.changed);
      if (review.added.length > 0)
        this.log(`pinned ${String(review.added.length)} new tool(s): ${review.added.join(', ')}`);
      if (review.replacement !== undefined) replacements.set(i, review.replacement);
    });
    if (changed.length === 0) return { out: line };
    const withheld = replacements.size > 0;
    const reason = `pinning: tool definition changed since pinned: ${changed.join(', ')} (${withheld ? 'withheld' : 'alert only'})`;
    this.log(`WARNING ${reason}`);
    if (!withheld) return { out: line, reason };
    // Rewrite only the affected results; everything else keeps its parsed value and key order.
    const parsed = JSON.parse(line) as unknown;
    const elements = (batch ? parsed : [parsed]) as { result: { tools: unknown } }[];
    for (const [i, tools] of replacements) {
      const el = elements[i];
      if (el !== undefined) el.result.tools = tools;
    }
    return { out: JSON.stringify(parsed), reason };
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

  private emitForwarded(
    from: Side,
    raw: string,
    messages: readonly Message[],
    decisions?: readonly (Decision | undefined)[],
  ): void {
    const related = this.track(from, messages);
    this.opts.onEvent?.({
      from,
      raw,
      messages,
      related,
      action: 'forwarded',
      ...(decisions === undefined ? {} : { decisions }),
      at: this.now(),
    });
  }

  /** Remember each tool's inputSchema from `tools/list` results (pages merge). */
  private learnTools(
    messages: readonly Message[],
    related: readonly (PendingRequest | undefined)[],
  ): void {
    messages.forEach((m, i) => {
      if (m.kind !== 'result' || related[i]?.method !== 'tools/list') return;
      const tools = m.message.result.tools;
      if (!Array.isArray(tools)) return;
      for (const t of tools as unknown[]) {
        if (typeof t !== 'object' || t === null) continue;
        const { name, inputSchema } = t as { name?: unknown; inputSchema?: unknown };
        if (typeof name === 'string' && typeof inputSchema === 'object' && inputSchema !== null) {
          this.toolSchemas.set(name, inputSchema);
        }
      }
    });
  }

  /** An event for messages the firewall answered or consumed itself (not tracked). */
  private emit(
    from: Side,
    raw: string,
    messages: readonly Message[],
    action: 'blocked' | 'handled',
    decisions: readonly (Decision | undefined)[] | undefined,
    reason: string,
  ): void {
    this.opts.onEvent?.({
      from,
      raw,
      messages,
      related: messages.map(() => undefined),
      action,
      reason,
      ...(decisions === undefined ? {} : { decisions }),
      at: this.now(),
    });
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

function isToolCall(m: Message): m is { kind: 'request'; message: JsonRpcRequest } {
  return m.kind === 'request' && m.message.method === 'tools/call';
}

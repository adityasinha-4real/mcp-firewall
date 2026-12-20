import { z } from 'zod';

/**
 * Zod schemas for the JSON-RPC envelope and the few MCP messages the proxy inspects.
 *
 * The proxy speaks every MCP revision it may meet (2025-11-25 with its `initialize` handshake,
 * 2026-07-28 without it), so these schemas check only what the proxy relies on. Every object is a
 * loose object: unknown fields are kept, and the proxy forwards the original bytes anyway.
 */

/** MCP request ids are strings or integers, never null. */
export const RequestIdSchema = z.union([z.string(), z.int()]);
export type RequestId = z.infer<typeof RequestIdSchema>;

const ParamsSchema = z.union([z.record(z.string(), z.unknown()), z.array(z.unknown())]);

export const JsonRpcRequestSchema = z.looseObject({
  jsonrpc: z.literal('2.0'),
  id: RequestIdSchema,
  method: z.string().min(1),
  params: ParamsSchema.optional(),
});
export type JsonRpcRequest = z.infer<typeof JsonRpcRequestSchema>;

export const JsonRpcNotificationSchema = z.looseObject({
  jsonrpc: z.literal('2.0'),
  method: z.string().min(1),
  params: ParamsSchema.optional(),
});
export type JsonRpcNotification = z.infer<typeof JsonRpcNotificationSchema>;

export const JsonRpcResultSchema = z.looseObject({
  jsonrpc: z.literal('2.0'),
  id: RequestIdSchema,
  result: z.record(z.string(), z.unknown()),
});
export type JsonRpcResult = z.infer<typeof JsonRpcResultSchema>;

export const JsonRpcErrorSchema = z.looseObject({
  jsonrpc: z.literal('2.0'),
  /** null only when the request id could not be read (parse error, invalid request). */
  id: RequestIdSchema.nullable(),
  error: z.looseObject({
    code: z.int(),
    message: z.string(),
    data: z.unknown().optional(),
  }),
});
export type JsonRpcError = z.infer<typeof JsonRpcErrorSchema>;

/** `notifications/cancelled` params. */
export const CancelledParamsSchema = z.looseObject({
  requestId: RequestIdSchema,
  reason: z.string().optional(),
});

/** `notifications/progress` params. */
export const ProgressParamsSchema = z.looseObject({
  progressToken: z.union([z.string(), z.number()]),
  progress: z.number(),
  total: z.number().optional(),
  message: z.string().optional(),
});

/** A request's `params._meta.progressToken`, if it asked for progress. */
const ProgressMetaSchema = z.looseObject({
  _meta: z.looseObject({ progressToken: z.union([z.string(), z.number()]) }),
});

export type Message =
  | { kind: 'request'; message: JsonRpcRequest }
  | { kind: 'notification'; message: JsonRpcNotification }
  | { kind: 'result'; message: JsonRpcResult }
  | { kind: 'error'; message: JsonRpcError };

export type Classified =
  | { ok: true; messages: Message[]; batch: boolean }
  | { ok: false; code: -32700 | -32600; reason: string; id: RequestId | null };

export const PARSE_ERROR = -32700;
export const INVALID_REQUEST = -32600;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Classify one already-parsed JSON value. The kind is decided by which keys are present. */
export function classifyValue(value: unknown): Message | string {
  if (!isRecord(value)) return 'message is not a JSON object';
  if ('method' in value) {
    if ('id' in value) {
      const r = JsonRpcRequestSchema.safeParse(value);
      return r.success
        ? { kind: 'request', message: r.data }
        : `invalid request: ${summarize(r.error)}`;
    }
    const n = JsonRpcNotificationSchema.safeParse(value);
    return n.success
      ? { kind: 'notification', message: n.data }
      : `invalid notification: ${summarize(n.error)}`;
  }
  if ('result' in value && !('error' in value)) {
    const r = JsonRpcResultSchema.safeParse(value);
    return r.success
      ? { kind: 'result', message: r.data }
      : `invalid result: ${summarize(r.error)}`;
  }
  if ('error' in value && !('result' in value)) {
    const e = JsonRpcErrorSchema.safeParse(value);
    return e.success ? { kind: 'error', message: e.data } : `invalid error: ${summarize(e.error)}`;
  }
  return 'not a JSON-RPC request, notification or response';
}

function summarize(error: z.ZodError): string {
  return error.issues
    .slice(0, 3)
    .map((i) => `${i.path.map(String).join('.') || '<root>'}: ${i.message}`)
    .join('; ');
}

function readId(value: unknown): RequestId | null {
  if (!isRecord(value)) return null;
  const id = RequestIdSchema.safeParse(value.id);
  return id.success ? id.data : null;
}

/**
 * Parse and classify one line from the wire.
 *
 * JSON-RPC batches (arrays) were removed from MCP in 2025-06-18 but older peers may still send
 * them, so a batch is accepted only if every element is valid. Anything the proxy cannot
 * classify is rejected rather than forwarded: an unvalidated message could smuggle a
 * `tools/call` past the policy engine.
 */
export function classifyLine(line: string): Classified {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return { ok: false, code: PARSE_ERROR, reason: 'parse error', id: null };
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return { ok: false, code: INVALID_REQUEST, reason: 'empty batch', id: null };
    }
    const messages: Message[] = [];
    for (const item of value) {
      const m = classifyValue(item);
      if (typeof m === 'string') {
        return { ok: false, code: INVALID_REQUEST, reason: m, id: readId(item) };
      }
      messages.push(m);
    }
    return { ok: true, messages, batch: true };
  }
  const m = classifyValue(value);
  if (typeof m === 'string') {
    return { ok: false, code: INVALID_REQUEST, reason: m, id: readId(value) };
  }
  return { ok: true, messages: [m], batch: false };
}

export function progressTokenOf(request: JsonRpcRequest): string | number | undefined {
  const meta = ProgressMetaSchema.safeParse(request.params);
  return meta.success ? meta.data._meta.progressToken : undefined;
}

const ToolCallParamsSchema = z.looseObject({ name: z.string() });

/** The tool name of a `tools/call` request. */
export function toolNameOf(request: JsonRpcRequest): string | undefined {
  if (request.method !== 'tools/call') return undefined;
  const p = ToolCallParamsSchema.safeParse(request.params);
  return p.success ? p.data.name : undefined;
}

/** Serialize a JSON-RPC error response the proxy itself sends. */
export function errorResponse(id: RequestId | null, code: number, message: string): string {
  return JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } });
}

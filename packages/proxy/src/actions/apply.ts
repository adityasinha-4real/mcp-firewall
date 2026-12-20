import type { JsonRpcRequest, RequestId } from '../protocol/schemas.js';

/**
 * Messages the firewall writes itself. Each is a valid MCP message, so a client never sees a
 * broken shape.
 */

const PROTOCOL_VERSION_META = 'io.modelcontextprotocol/protocolVersion';

/** True for a 2026-07-28 style request (version in `_meta`, which then requires `resultType`). */
export function isStatelessRequest(request: JsonRpcRequest): boolean {
  const params = request.params;
  if (typeof params !== 'object' || Array.isArray(params)) return false;
  const meta = params._meta;
  return typeof meta === 'object' && meta !== null && PROTOCOL_VERSION_META in meta;
}

/**
 * A `tools/call` result reporting that the firewall did not run the call. It's a tool error
 * (`isError: true`), not a protocol error, so the model sees the reason and can adapt.
 */
export function blockedToolResult(request: JsonRpcRequest, reason: string): string {
  return JSON.stringify(blockedToolResultValue(request.id, reason, isStatelessRequest(request)));
}

export function blockedToolResultValue(
  id: RequestId,
  reason: string,
  stateless: boolean,
): Record<string, unknown> {
  return {
    jsonrpc: '2.0',
    id,
    result: {
      ...(stateless ? { resultType: 'complete' } : {}),
      content: [{ type: 'text', text: `[mcp-firewall] Tool call blocked: ${reason}` }],
      isError: true,
    },
  };
}

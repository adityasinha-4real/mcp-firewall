import type { RequestId } from './schemas.js';

/** Who sent a message. */
export type Side = 'client' | 'server';

export const otherSide = (side: Side): Side => (side === 'client' ? 'server' : 'client');

export interface PendingRequest {
  /** Who sent the request. */
  readonly from: Side;
  readonly id: RequestId;
  readonly method: string;
  readonly sentAt: number;
  readonly progressToken?: string | number;
  /** `params.name` of a `tools/call`. */
  readonly tool?: string;
  cancelled: boolean;
}

/** `1` and `"1"` are different JSON-RPC ids. */
const key = (id: RequestId | string | number): string => `${typeof id}:${String(id)}`;

/**
 * Tracks in-flight requests in both directions, so a response is matched to its request by id,
 * never guessed from its shape. Client and server ids are separate namespaces: both sides may
 * use id 1 at the same time.
 */
export class Router {
  private readonly pending: Record<Side, Map<string, PendingRequest>> = {
    client: new Map(),
    server: new Map(),
  };
  private readonly progress = new Map<string, PendingRequest>();

  constructor(private readonly now: () => number = Date.now) {}

  /** Record a request sent by `from`. Returns the request it replaced if the id was reused. */
  trackRequest(
    from: Side,
    id: RequestId,
    method: string,
    { progressToken, tool }: { progressToken?: string | number; tool?: string } = {},
  ): PendingRequest | undefined {
    const map = this.pending[from];
    const previous = map.get(key(id));
    const entry: PendingRequest = {
      from,
      id,
      method,
      sentAt: this.now(),
      cancelled: false,
      ...(progressToken === undefined ? {} : { progressToken }),
      ...(tool === undefined ? {} : { tool }),
    };
    map.set(key(id), entry);
    if (progressToken !== undefined) this.progress.set(`${from}|${key(progressToken)}`, entry);
    return previous;
  }

  /** A response sent by `from` answers a request sent by the other side. */
  resolveResponse(from: Side, id: RequestId): PendingRequest | undefined {
    const map = this.pending[otherSide(from)];
    const entry = map.get(key(id));
    if (entry === undefined) return undefined;
    map.delete(key(id));
    if (entry.progressToken !== undefined) {
      this.progress.delete(`${entry.from}|${key(entry.progressToken)}`);
    }
    return entry;
  }

  /**
   * `notifications/cancelled` sent by `from` cancels a request that `from` sent. The entry stays
   * pending: the receiver may still answer, and that answer is forwarded unchanged.
   */
  cancel(from: Side, requestId: RequestId): PendingRequest | undefined {
    const entry = this.pending[from].get(key(requestId));
    if (entry !== undefined) entry.cancelled = true;
    return entry;
  }

  /** A progress notification sent by `from` refers to a request the other side sent. */
  progressFor(from: Side, token: string | number): PendingRequest | undefined {
    return this.progress.get(`${otherSide(from)}|${key(token)}`);
  }

  inFlight(from: Side): PendingRequest[] {
    return [...this.pending[from].values()];
  }
}

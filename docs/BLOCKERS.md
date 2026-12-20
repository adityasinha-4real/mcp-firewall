# Blockers and pending decisions

Questions that need a human. A heading `## OPEN` here means work is blocked on it, and the done-check lets the loop stop. Items under "Pending" are not blocking: there is a safe default, and work continues.

## Pending (not blocking)

### How does a human approve a `require_approval` call?
`require_approval` is enforced, but with no approver it denies (fail closed). The `Approver` interface in `packages/proxy/src/proxy/session.ts` is ready. Options:
1. **Ask through the MCP client.** Use `elicitation/create` (2025-11-25) or an `input_required` multi round-trip (2026-07-28). The prompt appears in the user's own client, but the request goes back to the same agent session, which an injected model could try to influence. It also depends on client support.
2. **Out of band.** An OS notification or a TTY prompt on the proxy's controlling terminal. This is independent of the model, but there may be no terminal when a desktop client launches the proxy.
3. **Through the dashboard.** The proxy waits and the dashboard (M5) shows Approve/Deny. This is independent of the model and has a good UX, but it needs the dashboard running.

Recommendation: start with 3 and fall back to 2, and never 1 alone, since the approval channel shouldn't be reachable by the model. Needs a decision before M5.

# packages/dashboard

Next.js 16 (App Router, server components), React 19, TypeScript strict. A **read-only** viewer for the proxy's audit database. Tests use vitest with `react-dom/server`.

## Layout
```
lib/db.ts            # open the audit db read-only (readonly + query_only), schema version check
lib/queries.ts       # pure queries + zod parsing of rows, JSON columns and URL filters
lib/load.ts          # run a query; a missing/unsupported db becomes a message, not a crash
components/ui.tsx    # badges, score bar, span highlighter, formatting
components/views.tsx # one pure view per page (overview, timeline, event, detections, pins)
app/                 # thin pages: parse searchParams, load, render a view
test/fixture.ts      # builds a db with the proxy's own AuditLogger, so the schema can't drift
```

## Rules
- Never write to the audit database. The proxy is the only writer.
- Parse every row and URL parameter with zod (`lib/queries.ts`). A malformed JSON column degrades to empty; it never breaks a page.
- Render stored content as text only: no `dangerouslySetInnerHTML`, and no auto-linking of URLs from payloads. The trail holds attacker-controlled text by design.
- Pages are dynamic (`force-dynamic`) and served with `no-store`. The dev and start scripts bind to 127.0.0.1: the trail holds tool traffic.
- Schema changes start in the proxy (`packages/proxy/src/audit/logger.ts`). Then bump `SUPPORTED_SCHEMA` here and update docs/ARCHITECTURE.md#storage.

## Commands
`pnpm -F dashboard dev` (reads `MCPFW_AUDIT_DB`, default `../../data/audit.db`) · `pnpm -F dashboard test` · `pnpm -F dashboard build`

# First prompt to paste into Claude Code

```
Read CLAUDE.md, docs/ARCHITECTURE.md, docs/THREAT_MODEL.md and docs/ROADMAP.md.

We're starting M0. Before writing code:
1. Check the current MCP spec (modelcontextprotocol.io) for the latest protocol revision, the stdio
   framing rules, and the exact shapes of tools/list, tools/call, resources/read, cancellation and
   progress. Note anything in docs/ARCHITECTURE.md that's out of date.
2. Propose the workspace scaffold: root package.json + pnpm-workspace.yaml, tsconfig base, eslint/prettier,
   the uv project for packages/detector, and a GitHub Actions workflow running all three test suites.
3. List the exact dependency versions you plan to use.

Wait for my OK, then implement M0 and stop.
```

After M0, use `/milestone` for each task, `/new-attack <description>` to grow the corpus, and `/bench` after detector changes.

Delete this file once the project is running.

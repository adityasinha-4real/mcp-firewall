#!/usr/bin/env bash
# Stop hook: exit 2 = keep working (stderr goes back to Claude). exit 0 = allowed to stop.
cd "$(dirname "$0")/.." || exit 0
input=$(cat)
cnt=/tmp/mcpfw_loops
if echo "$input" | grep -q '"stop_hook_active": *true'; then
  n=$(( $(cat $cnt 2>/dev/null || echo 0) + 1 )); echo $n > $cnt
  [ "$n" -ge 15 ] && { rm -f $cnt; exit 0; }          # hard cap per session
fi
fail() { echo "NOT DONE: $1 — fix it, update docs/PROGRESS.md, and continue." >&2; exit 2; }

# uv may be installed after Claude Code started (winget), so the hook's PATH can miss it.
if ! command -v uv >/dev/null 2>&1; then
  lad=$(cygpath -u "${LOCALAPPDATA:-}" 2>/dev/null || echo "${LOCALAPPDATA:-}")
  for d in "$lad/Microsoft/WinGet/Links" "$lad"/Microsoft/WinGet/Packages/astral-sh.uv_* "$HOME/.local/bin" "$HOME/.cargo/bin"; do
    [ -x "$d/uv" ] || [ -x "$d/uv.exe" ] && { export PATH="$d:$PATH"; break; }
  done
fi
export UV_NO_BINARY_PACKAGE=mypy   # local Application Control blocks mypy's compiled DLL

# Claude may stop cleanly if it hit a real human-decision blocker
[ -f docs/BLOCKERS.md ] && grep -q '^## OPEN' docs/BLOCKERS.md && { rm -f $cnt; exit 0; }

pnpm -s test      >/tmp/t.log 2>&1 || fail "pnpm test: $(tail -15 /tmp/t.log)"
pnpm -s lint      >/tmp/l.log 2>&1 || fail "lint: $(tail -15 /tmp/l.log)"
pnpm -s typecheck >/tmp/c.log 2>&1 || fail "typecheck: $(tail -15 /tmp/c.log)"
(cd packages/detector && uv run python -m pytest -q >/tmp/p.log 2>&1) || fail "pytest: $(tail -15 /tmp/p.log)"
grep '^- \[ \]' docs/ROADMAP.md | grep -v '\[HUMAN\]' | head -1 | grep -q . \
  && fail "next unchecked task: $(grep '^- \[ \]' docs/ROADMAP.md | grep -v '\[HUMAN\]' | head -1)"

rm -f $cnt; exit 0

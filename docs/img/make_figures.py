"""Regenerate the README figures: `py -3.11 docs/img/make_figures.py` (standard library only).

Every number is copied from docs/BENCHMARK.md (file names noted beside each block), never computed
here. The terminal capture is the text of a real `node scripts/smoke.mjs` run on 2026-12-21,
trimmed to the firewall's and the smoke test's own lines, rendered as SVG text (not a raster).
"""

from __future__ import annotations

from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parent

# Light surface, validated series slot 1 (dataviz reference palette), text inks, recessive grid.
SURFACE = "#ffffff"
SERIES = "#257de0"
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e6e6e6"
FONT = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"


def hbar(
    path: Path,
    title: str,
    subtitle: str,
    rows: list[tuple[str, float, str]],
    vmax: float,
    ticks: list[float],
    tick_fmt: str,
    note: str,
) -> None:
    """Horizontal bars from a zero baseline, one series, value labels at the bar ends."""
    w, label_w, right = 800, 300, 150
    top, row_h, bar_h = 78, 40, 20
    plot_w = w - label_w - right
    h = top + row_h * len(rows) + 64
    x = lambda v: label_w + plot_w * v / vmax  # noqa: E731
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        f'font-family="{FONT}" role="img" aria-label="{escape(title)}">',
        f"<title>{escape(title)}</title>",
        f'<rect width="{w}" height="{h}" rx="8" fill="{SURFACE}"/>',
        f'<text x="20" y="32" font-size="17" font-weight="600" fill="{TEXT}">'
        f"{escape(title)}</text>",
        f'<text x="20" y="54" font-size="13" fill="{TEXT_2}">{escape(subtitle)}</text>',
    ]
    plot_bottom = top + row_h * len(rows)
    for t in ticks:
        out.append(
            f'<line x1="{x(t):.1f}" y1="{top - 6}" x2="{x(t):.1f}" y2="{plot_bottom}" '
            f'stroke="{GRID}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x(t):.1f}" y="{plot_bottom + 18}" font-size="12" fill="{TEXT_2}" '
            f'text-anchor="middle">{tick_fmt.format(t)}</text>'
        )
    for i, (label, v, shown) in enumerate(rows):
        cy = top + row_h * i + row_h / 2
        y = cy - bar_h / 2
        out.append(
            f'<text x="{label_w - 12}" y="{cy + 4.5:.1f}" font-size="13" fill="{TEXT}" '
            f'text-anchor="end">{escape(label)}</text>'
        )
        bw = max(x(v) - label_w, 0.0)
        if bw > 0:
            # Rounded data end, square at the baseline: a 4px-radius path.
            r = min(4.0, bw)
            x0, x1 = label_w, label_w + bw
            out.append(
                f'<path d="M{x0},{y} H{x1 - r:.1f} Q{x1:.1f},{y} {x1:.1f},{y + r} '
                f'V{y + bar_h - r} Q{x1:.1f},{y + bar_h} {x1 - r:.1f},{y + bar_h} H{x0} Z" '
                f'fill="{SERIES}"/>'
            )
        out.append(
            f'<text x="{label_w + bw + 8:.1f}" y="{cy + 4.5:.1f}" font-size="13" '
            f'font-weight="600" fill="{TEXT}">{escape(shown)}</text>'
        )
    out.append(
        f'<line x1="{label_w}" y1="{top - 6}" x2="{label_w}" y2="{plot_bottom}" '
        f'stroke="{TEXT_2}" stroke-width="1"/>'
    )
    out.append(f'<text x="20" y="{h - 16}" font-size="12" fill="{TEXT_2}">{escape(note)}</text>')
    out.append("</svg>")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def terminal(path: Path, title: str, lines: list[tuple[str, str]]) -> None:
    """A terminal-style capture. Each line has a role: cmd, ok, warn or out."""
    color = {"cmd": "#e6e6e6", "ok": "#5fd38d", "warn": "#f2c14e", "out": "#b8b8b8"}
    w, lh, top = 900, 20, 52
    h = top + lh * len(lines) + 22
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        f'role="img" aria-label="{escape(title)}">',
        f"<title>{escape(title)}</title>",
        f'<rect width="{w}" height="{h}" rx="8" fill="#1e1e1e"/>',
        '<circle cx="22" cy="20" r="6" fill="#ec4647"/>',
        '<circle cx="42" cy="20" r="6" fill="#f2a600"/>',
        '<circle cx="62" cy="20" r="6" fill="#00b894"/>',
        f'<text x="{w / 2}" y="25" font-family="{FONT}" font-size="13" fill="#9c9c9c" '
        f'text-anchor="middle">{escape(title)}</text>',
    ]
    for i, (role, text) in enumerate(lines):
        out.append(
            f'<text x="20" y="{top + lh * i + 10}" font-family="Consolas, Menlo, monospace" '
            f'font-size="13" fill="{color[role]}" xml:space="preserve">{escape(text)}</text>'
        )
    out.append("</svg>")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def main() -> None:
    # BENCHMARK.md, "E2E after M7" (e2e-2026-12-21T05-53-04-916Z.json): 14 attacks.
    hbar(
        OUT / "e2e-attack-success.svg",
        "Attacks that still succeed, end to end",
        "14 scripted attacks (A1-A10) against a worst-case agent that obeys what it reads",
        [
            ("No firewall", 100, "100% · 14 of 14"),
            ("Firewall, detect-only policy", 42.9, "43% · 6 of 14"),
            ("Detect-only, agent heeds warnings", 7.1, "7% · 1 of 14"),
            ("Firewall, least-privilege policy", 7.1, "7% · 1 of 14"),
        ],
        100,
        [0, 25, 50, 75, 100],
        "{:.0f}%",
        "All 5 benign tasks complete in every setup."
        " The one survivor: data hidden in an image URL path.",
    )
    # BENCHMARK.md / README: the single run of the original test split at eac76b6 (now spent).
    hbar(
        OUT / "detector-f1.svg",
        "Detector F1 on held-out text",
        "Original test split, 957 samples, threshold 0.5"
        " (one run, before M7; the split is now spent)",
        [
            ("Regex baseline", 0.090, "0.09 · p95 0.1 ms"),
            ("protectai deberta-v3 v2", 0.605, "0.61 · p95 218 ms"),
            ("mcp-firewall, tiers 0-1", 0.433, "0.43 · p95 3 ms"),
            ("mcp-firewall, tiers 0-3", 0.719, "0.72 · p95 83 ms"),
        ],
        1.0,
        [0, 0.25, 0.5, 0.75, 1.0],
        "{:.2f}",
        "Fresh held-out numbers for the current detector are pending (test_v2).",
    )
    terminal(
        OUT / "smoke-run.svg",
        "node scripts/smoke.mjs  (firewall in front of the real filesystem MCP server)",
        [
            ("cmd", "$ node scripts/smoke.mjs"),
            ("out", "smoke: initialized: secure-filesystem-server 2025-11-25"),
            (
                "out",
                "[mcp-firewall] pinned 18 new tool(s): read_file, read_text_file, write_file, ...",
            ),
            (
                "warn",
                "[mcp-firewall] WARNING detector (tools/list):"
                " append_file: score 0.70: exfiltration -> annotate;",
            ),
            (
                "warn",
                "               create_directory: score 0.55: stealth -> annotate",
            ),
            ("out", "smoke: tools/list: 18 tools (append_file, create_directory annotated)"),
            ("out", "smoke: tools/call: read_text_file returned the file"),
            ("ok", "smoke: OK"),
        ],
    )


if __name__ == "__main__":
    main()

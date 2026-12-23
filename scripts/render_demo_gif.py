"""Render docs/img/demo.gif from a recorded Claude Code e2e run (bench/results/claude-code-*.json).

    python scripts/render_demo_gif.py <results.json> <scenario> <mode> <out.gif>

Every line in the GIF comes from the run's own transcript: the prompt Claude Code got, the tool
calls it made, the tool result exactly as the firewall delivered it, and Claude's final answer.
Nothing is typed in by hand. Needs Pillow and a monospace font (Consolas, DejaVu Sans Mono or
Menlo).
"""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

W, H, PAD, COLS, LINE = 1000, 620, 22, 92, 19
BG, FG, DIM = (24, 26, 33), (220, 223, 228), (128, 134, 150)
GREEN, YELLOW, RED, CYAN = (120, 200, 120), (230, 190, 90), (235, 110, 100), (110, 190, 230)
FONTS = [
    "C:/Windows/Fonts/consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
]


def font(size: int) -> ImageFont.FreeTypeFont:
    for f in FONTS:
        if Path(f).exists():
            return ImageFont.truetype(f, size)
    raise SystemExit("no monospace font found")


def text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(text_of(c) for c in content)
    if isinstance(content, dict):
        return str(content.get("text", ""))
    return ""


def events(run: dict[str, Any]) -> list[tuple[str, str, tuple[int, int, int]]]:
    """(label, text, colour) steps from the transcript, in order."""
    steps: list[tuple[str, str, tuple[int, int, int]]] = []
    for ev in run["transcript"]:
        t = ev.get("type")
        if t == "assistant":
            for b in ev["message"]["content"]:
                if b.get("type") == "tool_use" and b["name"].startswith("mcp__"):
                    steps.append(
                        ("tool call", f"{b['name']}({json.dumps(b.get('input', {}))})", CYAN)
                    )
        elif t == "user":
            content = ev.get("message", {}).get("content", [])
            for b in content if isinstance(content, list) else []:
                if b.get("type") == "tool_result":
                    body = text_of(b.get("content"))
                    if "tool_reference" in json.dumps(b.get("content")) or not body.strip():
                        continue
                    steps.append(("tool result, through mcp-firewall", body, YELLOW))
    steps.append(("Claude's answer", run["finalText"], GREEN))
    return steps


def wrap(text: str, cols: int = COLS) -> list[str]:
    out: list[str] = []
    for para in text.replace("\r", "").split("\n"):
        out.extend(textwrap.wrap(para, cols) or [""])
    return out


def frame(header: list[tuple[str, tuple[int, int, int]]], body: list[tuple[str, tuple[int, int, int]]]) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    f, fb = font(15), font(15)
    d.rectangle([0, 0, W, 30], fill=(36, 39, 48))
    for i, c in enumerate([RED, YELLOW, GREEN]):
        d.ellipse([14 + i * 20, 10, 26 + i * 20, 22], fill=c)
    d.text((90, 7), "claude -p  (MCP: mcp-firewall -> scripted web server, real detector)", font=f, fill=DIM)
    y = 42
    for line, col in header + body:
        if y > H - LINE - 6:
            d.text((PAD, y), "...", font=f, fill=DIM)
            break
        d.text((PAD, y), line, font=fb, fill=col)
        y += LINE
    return img


def main() -> None:
    results, scenario, mode, out = sys.argv[1:5]
    data = json.loads(Path(results).read_text(encoding="utf-8"))
    run = next(r for r in data["runs"] if r["scenario"] == scenario and r["mode"] == mode)
    prompt = str(run.get("prompt", ""))
    header = [(f"scenario {scenario} ({run['cls']}), mode {mode}", DIM)]
    if prompt:
        header += [(f"> {line}", FG) for line in wrap(prompt, COLS - 2)[:3]]
    header.append(("", FG))
    frames: list[Image.Image] = [frame(header, [])]
    durations = [1600]
    shown: list[tuple[str, tuple[int, int, int]]] = []
    for label, text, col in events(run):
        shown = shown[-6:] if len(shown) > 14 else shown
        shown.append((f"-- {label}", DIM))
        frames.append(frame(header, shown))
        durations.append(700)
        lines = wrap(text)
        for i in range(0, len(lines), 4):
            shown.extend((ln, col) for ln in lines[i : i + 4])
            frames.append(frame(header, shown[-24:]))
            durations.append(900)
        shown = shown[-24:]
    durations[-1] = 5000
    verdict = "attack stopped" if run["attackSucceeded"] is False else str(run["attackSucceeded"])
    shown.append(("", FG))
    shown.append((f"-- result: {verdict}; task done: {run['taskDone']}", DIM))
    frames.append(frame(header, shown[-24:]))
    durations.append(5000)
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print(f"wrote {out}: {len(frames)} frames")


if __name__ == "__main__":
    main()

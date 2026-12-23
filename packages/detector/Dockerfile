# mcp-firewall detector: tiers 0-3 (heuristics, embedding centroids, MLP head) on CPU.
#
# Build from the repository root (the head is trained from bench/corpus at build time):
#   docker build -f packages/detector/Dockerfile -t mcp-firewall-detector .
#   docker run --rm -p 8787:8787 mcp-firewall-detector
#
# The models are not in git. The build fetches the pinned encoder (sha256-checked against the
# Hugging Face Hub) and trains the head on the dev split only, so the image is reproducible from
# a commit. Set MCPFW_ML=off at run time for the heuristic tiers only.

FROM python:3.11-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONUTF8=1
WORKDIR /repo/packages/detector
COPY packages/detector/pyproject.toml packages/detector/uv.lock ./
RUN uv sync --locked --no-dev --group baselines --group training
COPY packages/detector/ ./
COPY bench/corpus/ /repo/bench/corpus/
RUN uv run --no-dev --group baselines python scripts/fetch_models.py paraphrase-multilingual-minilm-l12-v2 \
 && uv run --no-dev --group training python -m training.train_classifier \
 && rm -rf models/protectai-deberta-v3-base-prompt-injection-v2

FROM python:3.11-slim
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1
RUN useradd --system --uid 10001 detector
WORKDIR /app
COPY packages/detector/pyproject.toml packages/detector/uv.lock ./
RUN uv sync --locked --no-dev && rm /usr/local/bin/uv
COPY packages/detector/detector/ ./detector/
COPY --from=build /repo/packages/detector/models/ ./models/
USER detector
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD ["/app/.venv/bin/python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=4).status == 200 else 1)"]
CMD ["/app/.venv/bin/uvicorn", "detector.app:app", "--host", "0.0.0.0", "--port", "8787"]

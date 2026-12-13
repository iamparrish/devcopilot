# DevCopilot

**Hybrid static + Gemini AI engineering assistant spanning code review, security auditing, debugging, PR/diff review, unit test generation, and a deterministic CI/CD ship verdict.**

- **Repository:** <https://github.com/iamparrish/devcopilot.git>

## Challenge 4 Fit

**Challenge 4 (Developer Tools & AI Engineering)** asks how AI can take part across the full software lifecycle rather than just generating code. DevCopilot embeds AI alongside deterministic engineering controls at every stage:

- **Write & Review (`review`)**: Catch logic bugs, anti-patterns, and maintainability debt early.
- **Secure (`security`)**: Combine an instant deterministic OWASP/secret scanner with deeper AI threat modeling.
- **Debug (`debug`)**: Correlate source code with stack traces or error logs to isolate root cause.
- **Test (`tests`)**: Generate edge-case unit tests and an untested-scenarios checklist.
- **Ship (`diff` + `app.cli`)**: Review unified git diffs for PR risk, then gate CI/CD pipelines deterministically with `python -m app.cli`—even when AI is offline or disabled.

If `GEMINI_API_KEY` is missing, rate-limited, truncated, or unavailable, DevCopilot automatically degrades to `static-only` mode with an explicit `ai_notice` and keeps enforcing the deterministic ship verdict.

## Judge's Guide

| Scoring Parameter | Concrete Evidence in Repository |
| --- | --- |
| **1. Code quality** | Modular backend (`app/config.py`, `app/schemas.py`, `app/scanner.py`, `app/verdict.py`, `app/analyzer.py`, `app/prompts.py`, `app/cli.py`, `app/middleware.py`, `app/main.py`), Protocols & complete type hints (`mypy` clean), docstrings/JSDoc, `pyproject.toml` Ruff rules (`E,F,I,B,UP,SIM,C4,C90,S`, `max-complexity = 10`), `ruff check .` & `ruff format --check .`. |
| **2. Security** | Pure ASGI `BodySizeLimitMiddleware` (100 KB cap before parsing) & `RequestContextMiddleware` (`app/middleware.py`), strict CSP + security headers, prompt-injection delimiters & neutralization (`app/prompts.py`), trusted-hop `X-Forwarded-For` sliding-window rate limiter (`app/ratelimit.py`), ReDoS-safe scanner (`app/scanner.py`), secret redaction in logs/explanations (`app/logging_setup.py`), zero unsafe DOM sinks (`tests/test_frontend_static.py`). |
| **3. Efficiency** | Thread-safe SHA-256 LRU+TTL cache (`app/cache.py`), async `client.aio` + `asyncio.Semaphore` concurrency cap (`app/analyzer.py`), `GZipMiddleware`, linear-time scanner (`tests/test_scanner.py::test_pathological_20k_input_scans_under_one_second`), zero-framework vanilla ES modules (`app/static/js/`). |
| **4. Testing** | 99 non-live Python tests (+ 1 live Gemini integration test) (`tests/test_*.py`) with `>= 85%` coverage gate (`pytest --cov=app --cov-fail-under=85`), 7 Node.js unit tests (`tests/js/*.test.mjs`), shared contract fixture (`tests/fixtures/sample_response.json`, `tests/test_contract.py`), live smoke script (`scripts/smoke_test.py`), GitHub Actions CI (`.github/workflows/ci.yml`). |
| **5. Accessibility** | WCAG 2.1 AA contrast-verified light/dark/system palettes (`app/static/css/tokens.css`), landmarks, skip link, single `<h1>`, keyboard radiogroup tabs, `aria-live` regions, shape+text severity badges, `prefers-reduced-motion` (`app/static/css/base.css`), automated HTML/a11y audit (`tests/test_frontend_static.py`). |
| **6. Problem statement alignment** | Full 5-stage lifecycle UI (`app/static/index.html`), deterministic CI/CD gate CLI (`app/cli.py`), reusable GitHub Actions gate example below, and graceful hybrid/static-only architecture. |

## Features

- **5 Lifecycle Modes**: `review`, `security`, `debug`, `diff`, `tests`.
- **Hybrid Engine**: Deterministic ReDoS-safe static scanner always runs first; Gemini adds structured deeper findings (`google-genai` `client.aio` with `response_schema`).
- **Deterministic Ship Gate**: Pure-Python verdict engine (`blocked` on critical, `needs_fixes` on high or >= 3 medium, `unverified` in static-only mode when no blocking patterns matched, else `ready`).
- **Accessible Vanilla UI**: Zero frameworks, zero build step, CSP-clean ES modules, line-numbered editor with drag-and-drop upload, 15 curated samples, LCS diff viewer, Markdown/JSON export, local history drawer, and keyboard shortcuts.

## Pipeline Architecture

```mermaid
flowchart LR
  A[Request] --> B[ASGI Middleware: Request ID, 100 KB Cap, CSP]
  B --> C[Pydantic Validation & Trusted-Hop Rate Limit]
  C --> D{SHA-256 LRU+TTL Cache}
  D -- Hit --> H[Response + Fresh Request ID]
  D -- Miss --> E[Deterministic Static Scanner]
  E --> F{AI Enabled & Key Set?}
  F -- Yes --> G[Gemini Structured Output + Retries/Fallback]
  F -- No / Failure --> I[Static-Only Degradation + ai_notice]
  G --> J[Merge, Dedupe, Clamp Scores, Ship Verdict]
  I --> J
  J --> H
```

Built with **Google Antigravity** and the **Gemini API**.

## Quick Start

```bash
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser. Without `GEMINI_API_KEY`, DevCopilot runs cleanly in `static-only` mode. Copy `.env.example` to `.env` (or export `GEMINI_API_KEY`) to enable hybrid Gemini analysis.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | *(unset)* | Gemini API key; if unset, app runs in `static-only` mode. |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Primary Gemini model ID for structured output. |
| `GEMINI_FALLBACK_MODEL` | `gemini-3.5-flash` | Optional fallback model used on the final retry attempt. |
| `GEMINI_TIMEOUT_SECONDS` | `45` | Per-call timeout for Gemini requests (`1..300`). |
| `GEMINI_CONCURRENCY_LIMIT` | `4` | Max concurrent Gemini API calls via `asyncio.Semaphore`. |
| `RATE_LIMIT_PER_MINUTE` | `10` | Sliding-window requests per minute per client IP on `/api/analyze`. |
| `TRUSTED_PROXY_HOPS` | `1` | Proxy hops counted from the right of `X-Forwarded-For`. |
| `ENABLE_DOCS` | `0` | Set to `1` to enable `/docs`, `/redoc`, and `/openapi.json`. |
| `LOG_LEVEL` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |

## Code Quality

DevCopilot enforces strict module boundaries, small single-purpose functions, complete type hints/JSDoc, and zero-build vanilla frontend separation:

- **Backend Layout (`app/`)**: `config.py` (settings & constants), `schemas.py` (API/domain Pydantic contracts), `scanner.py` (declarative static rules), `verdict.py` (pure ship-gate policy), `prompts.py` (line-numbered prompt isolation), `analyzer.py` (`HybridAnalyzer` orchestration), `cache.py` (thread-safe LRU+TTL), `ratelimit.py` (trusted-hop sliding window), `middleware.py` (pure ASGI security/size caps), `logging_setup.py` (JSON redaction), `cli.py` (offline CI gate), and `main.py` (FastAPI wiring).
- **Frontend Layout (`app/static/js/`)**: `api.js`, `diff.js`, `export.js`, `highlight.js`, `history.js`, `render.js`, `samples.js`, `theme.js` (single-responsibility ES modules) wired by `main.js`. CSS design tokens live exclusively in `app/static/css/tokens.css`.
- **Checks**: Ruff enforces `E`, `F`, `I`, `B`, `UP`, `SIM`, `C4`, `C90` (`max-complexity = 10`), and `S` rules across `app/`, `tests/`, and `scripts/`.

Run quality, coverage, and test gates locally:

```bash
ruff check .
ruff format --check .
pytest --cov=app --cov-fail-under=85 -q
node --test tests/js/*.test.mjs
bash scripts/preflight.sh
```

With the server running on port `8000`:

```bash
BASE_URL=http://127.0.0.1:8000 python scripts/smoke_test.py
```

## API Reference

- `GET /health` -> `{"status":"ok"}`
- `GET /ready` -> `{"status":"ready","ai_available":bool,"model":str}`
- `GET /api/meta` -> version, mode metadata, limits, and `ai_available`
- `POST /api/analyze` -> hybrid or static-only analysis response

Example request:

```bash
curl -s -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"mode":"security","code":"eval(user_input)","use_ai":false}'
```

## CLI & GitHub Actions Gate

Run the deterministic static scanner offline in CI with zero API keys:

```bash
python -m app.cli app/*.py --format markdown --fail-on blocked
```

Copy-paste GitHub Actions step for any repository:

```yaml
- name: DevCopilot Static Ship Gate
  run: python -m app.cli src/**/*.py --format markdown --fail-on blocked
```

Exit codes: `0` (acceptable verdict), `1` (blocked / threshold failed), `2` (usage or missing-file error).

## Security Design

- **Pure ASGI Middleware**: `BodySizeLimitMiddleware` rejects requests over `100 KB` (`413`) before body parsing (both `Content-Length` and streamed chunks). `RequestContextMiddleware` attaches a generated `X-Request-ID`, `Cache-Control: no-store` on `/api/*`, and strict CSP headers (`script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`).
- **Cloud Run `X-Forwarded-For` Client IP**: Cloud Run appends the connecting client IP and edge proxy IP(s) to the right of `X-Forwarded-For`, whereas a caller can spoof the leftmost entry. `extract_client_ip()` reads `TRUSTED_PROXY_HOPS` (`1` by default) from the right and falls back to the socket peer address when absent.
- **Prompt Injection Defense**: Untrusted code, diffs, and logs are fenced with unique per-request random delimiters, delimiter collisions are neutralized, and system instructions treat fenced blocks strictly as data.
- **Safe Output & Logging**: JSON logs redact API keys, bearer tokens, and secrets; validation errors never echo user payloads; frontend JS uses `textContent` and `createElement` exclusively.

## Accessibility & Design System

- **Accessibility**: Semantic landmarks (`header`, `nav`, `main`, `footer`), skip link, single `<h1>`, keyboard-navigable mode radiogroup, `aria-live` status/results regions, focus move on results load, non-color severity indicators (shape + text), `>= 44px` touch targets, `prefers-reduced-motion` support, and WCAG 2.1 AA contrast (`>= 4.5:1`) verified across light and dark palettes.
- **Design System**: System sans/mono typography, layered light (`#F6F7FB` / `#FFFFFF` / `#5343D6`) and dark (`#0E101D` / `#151829` / `#9A8DFF`) tokens in `app/static/css/tokens.css`, 1px borders with subtle surface elevation, and a print stylesheet.

## Deployment (GitHub Pages & Google Cloud Run)

### GitHub Pages (Static UI)

The repository includes a root `index.html` and `.nojekyll` referencing `app/static/` with relative paths so GitHub Pages serves the DevCopilot UI directly instead of `README.md`:

1. Push to `main`.
2. In **Settings → Pages**, set **Source** to **Deploy from a branch**, choose `main` and `/ (root)`, and save.

> **Note:** GitHub Pages serves static files only; `/api/meta` and `/api/analyze` require running the FastAPI backend (locally or on Cloud Run).

### Google Cloud Run (Full Hybrid Backend + UI)

DevCopilot runs read-only with no writable local filesystem dependencies. Deploy directly to Google Cloud Run from source with environment variables:

```bash
gcloud run deploy devcopilot \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars "GEMINI_MODEL=gemini-3.5-flash-lite,RATE_LIMIT_PER_MINUTE=10,TRUSTED_PROXY_HOPS=1"
```

Or bind `GEMINI_API_KEY` securely via Secret Manager:

```bash
gcloud run deploy devcopilot \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --set-secrets "GEMINI_API_KEY=gemini-api-key:latest" \
  --set-env-vars "GEMINI_MODEL=gemini-3.5-flash-lite,RATE_LIMIT_PER_MINUTE=10,TRUSTED_PROXY_HOPS=1"
```

> **Scaling Note**: In-memory LRU+TTL cache (`app/cache.py`) and sliding-window rate-limiter buckets (`app/ratelimit.py`) are per-instance. Multi-instance Cloud Run deployments maintain independent caches and per-instance rate-limit counters unless backed by an external store such as Redis/Memorystore.

## Limitations and Future Work

- **Live Gemini API Verification**: Verified with `scripts/check_gemini.py`, `tests/test_live_gemini.py`, and live `/api/analyze` calls using `gemini-3.5-flash-lite`.
- **Local Docker Build**: The `Dockerfile` and `.dockerignore` follow Cloud Run best practices (`python:3.12-slim`, non-root user, `$PORT`), though the image build could not be executed locally because the Docker CLI is not installed on this machine.
- **Future Work**: Optional Redis backend for shared multi-instance rate limiting/caching, SARIF output format in `app.cli`, and multi-file archive uploads.

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -x ".venv/Scripts/python.exe" ]]; then
  PY=".venv/Scripts/python.exe"
  RUFF=".venv/Scripts/ruff.exe"
elif [[ -x ".venv/bin/python" ]]; then
  PY=".venv/bin/python"
  RUFF=".venv/bin/ruff"
else
  PY="python3"
  if ! command -v "$PY" >/dev/null 2>&1; then
    PY="python"
  fi
  RUFF="ruff"
fi

FAIL=0
pass() { echo "[PASS] $1"; }
warn() { echo "[WARN] $1"; }
fail() { echo "[FAIL] $1"; FAIL=1; }

# 1. Single git branch check
BRANCH_COUNT=$(git for-each-ref --format='%(refname:short)' refs/heads | wc -l | tr -d ' ')
if [[ "$BRANCH_COUNT" -eq 1 ]]; then
  pass "Single local git branch ($(git branch --show-current))"
else
  fail "Expected 1 local branch, found $BRANCH_COUNT"
fi

# 2. Working tree size (excluding .git and .venv) under 10 MB
REPO_BYTES=$("$PY" -c "
import os
total = 0
for root, dirs, files in os.walk('.'):
    dirs[:] = [d for d in dirs if d not in {'.git', '.venv', 'venv', '__pycache__', '.pytest_cache', '.ruff_cache'}]
    for name in files:
        total += os.path.getsize(os.path.join(root, name))
print(total)
")
if [[ "$REPO_BYTES" -lt 10485760 ]]; then
  pass "Working tree size under 10 MB (${REPO_BYTES} bytes)"
else
  fail "Working tree exceeds 10 MB (${REPO_BYTES} bytes)"
fi
git count-objects -vH

# 3. No tracked .env
if git ls-files --error-unmatch .env >/dev/null 2>&1; then
  fail ".env is tracked in git!"
else
  pass "No tracked .env file"
fi

# 4. No secret-like literals in tracked files
SECRET_HITS=$("$PY" -c "
import re, subprocess
patterns = [
    re.compile(r'AIza[0-9A-Za-z_-]{35}'),
    re.compile(r'AKIA[0-9A-Z]{16}'),
    re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
]
files = subprocess.check_output(['git', 'ls-files'], text=True).splitlines()
hits = []
for f in files:
    try:
        text = open(f, encoding='utf-8', errors='ignore').read()
    except OSError:
        continue
    for pat in patterns:
        if pat.search(text):
            hits.append(f'{f}: {pat.pattern}')
print('\n'.join(hits))
")
if [[ -z "$SECRET_HITS" ]]; then
  pass "No secret-like literals in tracked files"
else
  echo "$SECRET_HITS"
  fail "Secret-like literals found in tracked files"
fi

# 5. Required files exist
REQUIRED_FILES=(
  app/main.py app/config.py app/schemas.py app/scanner.py app/verdict.py
  app/prompts.py app/analyzer.py app/cache.py app/ratelimit.py app/middleware.py
  app/logging_setup.py app/cli.py app/static/index.html
  Dockerfile .dockerignore requirements.txt requirements-dev.txt pyproject.toml
  .gitignore .env.example LICENSE Makefile README.md .github/workflows/ci.yml
)
MISSING=0
for req in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "$req" ]]; then
    fail "Missing required file: $req"
    MISSING=1
  fi
done
if [[ "$MISSING" -eq 0 ]]; then
  pass "All required project files present"
fi

# 6. Remote origin check (warning only if unset locally)
if ORIGIN_URL=$(git remote get-url origin 2>/dev/null); then
  if [[ "$ORIGIN_URL" == *.git ]]; then
    pass "git remote origin ends with .git ($ORIGIN_URL)"
  else
    warn "git remote origin does not end with .git: $ORIGIN_URL"
  fi
else
  warn "git remote origin is not configured yet"
fi

# 7. Lint, format, and coverage gate
if "$RUFF" check . && "$RUFF" format --check .; then
  pass "ruff check and format passed"
else
  fail "ruff check or format failed"
fi

if "$PY" -m pytest -m "not live" --cov=app --cov-fail-under=85 -q; then
  pass "pytest coverage gate (>= 85%) passed"
else
  fail "pytest coverage gate failed"
fi

if command -v node >/dev/null 2>&1; then
  if node --test tests/js/*.test.mjs; then
    pass "Node.js unit tests passed"
  else
    fail "Node.js unit tests failed"
  fi
fi

if [[ "$FAIL" -ne 0 ]]; then
  echo "PREFLIGHT FAILED"
  exit 1
fi
echo "PREFLIGHT PASSED"

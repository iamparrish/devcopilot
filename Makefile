PYTHON ?= python
PORT ?= 8080

.PHONY: install run test lint format cov smoke preflight

install:
	$(PYTHON) -m pip install -r requirements-dev.txt

run:
	$(PYTHON) -m uvicorn app.main:app --host 0.0.0.0 --port $(PORT)

test:
	$(PYTHON) -m pytest -q
	node --test tests/js/*.test.mjs

lint:
	ruff check .
	ruff format --check .

format:
	ruff format .
	ruff check --fix .

cov:
	$(PYTHON) -m pytest --cov=app --cov-fail-under=85 -q

smoke:
	$(PYTHON) scripts/smoke_test.py

preflight:
	bash scripts/preflight.sh

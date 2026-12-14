# Yerel denetimler — CI'daki işlerin aynısı, throwaway container'larda
# (sunucuda python/node kurulu değil). Repo kökünden çalıştır.
GITLEAKS_IMAGE := zricethezav/gitleaks:v8.30.0

.PHONY: check test lint frontend secrets-scan hooks

check: lint test frontend secrets-scan

test:
	docker run --rm --network host -e PYTHONDONTWRITEBYTECODE=1 -v "$(CURDIR)":/repo:ro -w /repo python:3.11-slim-bookworm \
	  sh -c "pip install -q -r backend/requirements.txt -r backend/requirements-dev.txt && python -m pytest -q -p no:cacheprovider"

lint:
	docker run --rm --network host -v "$(CURDIR)":/repo:ro -w /repo python:3.11-slim-bookworm \
	  sh -c "pip install -q \$$(grep -E '^ruff==' backend/requirements-dev.txt) && ruff check --no-cache backend"

frontend:
	docker run --rm --network host -v "$(CURDIR)/frontend":/src:ro node:20-bookworm-slim \
	  sh -c "cp -r /src /app && cd /app && rm -rf node_modules && npm ci --silent && npm run lint && npm run build"

secrets-scan:
	docker run --rm -v "$(CURDIR)":/repo:ro $(GITLEAKS_IMAGE) git /repo --no-banner --redact

hooks:
	git config core.hooksPath .githooks

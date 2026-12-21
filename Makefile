PY ?= .venv/bin/python
export CG_DATA_DIR ?= ./data

.PHONY: setup install web-install init dev web-dev build test lint typecheck e2e attack-lab bench load-test load-trials eval-program test-e2e-all test-deploy verify-release static-demo docker docker-local-base test-postgres compose verify-stages zip clean

setup: install web-install init           ## one-shot local setup

install:                                  ## Python 3.12 venv + pinned deps
	python3.12 -m venv .venv
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -c requirements.lock -e ".[dev]"

web-install:
	cd web && npm ci

init:                                     ## migrate + seed synthetic data (prints demo virtual keys once)
	.venv/bin/causalgate init

dev:                                      ## API on :8000 (serves web/dist when built)
	.venv/bin/causalgate serve --host 127.0.0.1 --port 8000

web-dev:                                  ## Vite dev server on :5173 proxying to :8000
	cd web && npm run dev

build:                                    ## production frontend build (served by the API)
	cd web && npm run build

test:
	$(PY) -m pytest -q --cov=causalgate --cov-report=term

test-postgres:                            ## same suite on PostgreSQL+pgvector and Redis (set PG_URL / REDIS_URL)
	CG_TEST_POSTGRES_URL=$${PG_URL:-postgresql+psycopg://postgres:postgres@127.0.0.1:5432} \
	CG_TEST_REDIS_URL=$${REDIS_URL:-redis://127.0.0.1:6379/0} $(PY) -m pytest -q

lint:
	.venv/bin/ruff check src tests scripts evals examples && .venv/bin/ruff format --check src tests scripts evals examples

typecheck:
	.venv/bin/mypy src && cd web && npx tsc --noEmit -p tsconfig.json

e2e: build
	cd web && npx playwright test

attack-lab:
	.venv/bin/causalgate attack-lab

bench:                                    ## 200 scenarios x 4 baselines -> evals/results/latest
	.venv/bin/causalgate bench

load-test:                                ## 50 concurrent clients (saturation + paced)
	$(PY) scripts/load_test.py --clients 50 --requests 60

load-trials:                              ## 3 independent trials, server and generator on separate CPUs
	$(PY) scripts/load_test.py --trials 3 --server-cpus 0 --generator-cpus 1

eval-program:                             ## five-tier evaluation (properties, regression, held-out, external, ops)
	.venv/bin/causalgate eval-program --trials 3

test-e2e-all:                             ## every browser suite (backend, static, cross-origin, public demo)
	cd web && npm run build && npx playwright test && npx playwright test -c playwright.crossorigin.config.ts \
	  && npx playwright test -c playwright.publicdemo.config.ts && npm run build:static \
	  && npx playwright test -c playwright.static.config.ts

test-deploy:                              ## real nginx edge test + container profile checks (needs nginx, docker)
	bash scripts/test_nginx_proxy.sh && bash scripts/test_container_profiles.sh causalgate-enterprise:1.3.1

verify-release:                           ## check a release archive: make verify-release ZIP=dist/<name>.zip
	$(PY) scripts/verify_release.py $(ZIP)

static-demo:                              ## record snapshots and build the read-only Vercel demo
	$(PY) scripts/export_static_demo.py && cd web && npm run build:static

docker:
	docker build -t causalgate-enterprise:1.3.1 .

docker-local-base:                        ## build with substitute base images (no Docker Hub; see docs/DEPLOYMENT.md)
	bash scripts/build_local_base_images.sh && docker build --network host \
	  --build-arg NODE_IMAGE=cg-local/node:22-noble --build-arg PYTHON_IMAGE=cg-local/ubuntu-python:3.12-noble \
	  $${BUILD_CA:+--secret id=build_ca,src=$$BUILD_CA} -t causalgate-enterprise:1.3.1 .

compose:
	docker compose up --build

verify-stages:                            ## container-equivalent checks when no registry access is available
	bash scripts/verify_container_stages.sh

zip:
	$(PY) scripts/package_release.py

clean:
	rm -rf data .pytest_cache .mypy_cache .ruff_cache web/dist web/test-results htmlcov coverage.xml

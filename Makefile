# Unified Makefile (PR2.5, dx/first-sight-onboarding-polish).
#
# Upstream build.sh / dev.sh / scripts/verify.sh are untouched: every target
# here is additive and wraps the same commands the docs describe, so a fresh
# clone has one obvious entry point.
#
#   make help         list targets
#   make pep-verify   60-second standalone PEP verification (zero .env needed)
#   make docker-build build every image the full stack needs
#   make test-unit    the Go unit suites that must stay green

SHELL := /bin/bash
GO ?= go
PEP_IMAGE ?= rhodawk-pep:local
SCOPE_COMPILER_IMAGE ?= rhodawk-scope-compiler:local
VALIDATOR_IMAGE ?= rhodawk-validator:local

.PHONY: help pep-build pep-verify stage1-verify release-verify scope-compiler-build validator-build docker-build build build-full test-unit test-docker

help: ## show this help
	@awk 'BEGIN { FS = ":.*?## " } /^[a-zA-Z0-9_-]+:.*?## / { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## go build ./... (all Go packages, default build tag)
	$(GO) build ./...

build-full: ## build web/ static export into server/webui/dist, then go build -tags embedui ./... (single-binary release build)
	cd web && npm ci && npm run build:static
	rm -rf server/webui/dist
	mkdir -p server/webui/dist
	cp -r web/out/. server/webui/dist/
	$(GO) build -tags embedui ./...

pep-build: ## build the vendored 3-plane PEP image (rhodawk-pep:local) from pep/
	docker build -f pep/docker/Dockerfile.proxy -t $(PEP_IMAGE) pep

scope-compiler-build: ## build the one-shot scope compiler image (rhodawk-scope-compiler:local) from pep/ (PR7)
	docker build -f pep/docker/Dockerfile.scope-compiler -t $(SCOPE_COMPILER_IMAGE) pep

validator-build: ## build the one-shot 5-gate validator image (rhodawk-validator:local) from validation/ (PR16)
	docker build -f validation/Dockerfile.validator -t $(VALIDATOR_IMAGE) validation

scope-compiler-run: ## one-shot compile via compose: make scope-compiler-run HANDLE=https://hackerone.com/acme
	docker compose run --rm scope-compiler $(HANDLE) --output /out/compiled_scope.json --json

pep-verify: ## standalone PEP verification: build + boot pep/docker-compose.yml, audit/tamper/chaos checks (zero .env needed)
	bash scripts/verify_pep_standalone.sh

stage1-verify: ## Stage 1 live containment gate: build images, boot a sealed per-task PEP + egress proxy, prove zero-leak 3-plane containment and audit verification (zero .env needed)
	bash scripts/verify_stage1_live.sh

release-verify: ## v1.0.0 release gate (PR24): Go contract suites, web static checks + export, single-binary embedded-UI build, and the release-artifact presence check (docs/RELEASE_v1.0.0.md sec 3.8)
	$(GO) test -race -count=1 ./cmd/rhodawk/... ./mcp/... ./cmd/artex-mcp-server/... ./verify/... ./governance/...
	cd web && npm ci && npm run check && npm run test:i18n && npm run build:static
	rm -rf server/webui/dist && mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist/
	$(GO) build -tags embedui ./...
	@for f in LICENSE NOTICE commands/README.md docs/RELEASE_v1.0.0.md; do \
		if [ ! -f "$$f" ]; then echo "release artifact missing: $$f"; exit 1; fi; \
	done
	@echo "release-verify: all gates green (contract suites, web export, embedded-UI build, artifacts present)"

docker-build: ## build artex, artex-runner, artex-worker (profiled), artex-egress-proxy (profiled), pep, scope-compiler and validator images
	docker build -t artex:local .
	docker build -f Dockerfile.runner -t artex-runner:local .
	docker build -f Dockerfile.worker -t artex-worker:local .
	docker build -f Dockerfile.egress-proxy -t artex-egress-proxy:local .
	$(MAKE) pep-build
	$(MAKE) scope-compiler-build
	$(MAKE) validator-build

test-unit: ## go test ./server/... ./sandbox/... ./traffic/... -count=1
	$(GO) test ./server/... ./sandbox/... ./traffic/... -count=1

test-docker: ## ARTEX_SANDBOX_DOCKER_TEST=1 go test ./sandbox/... -v -count=1 (needs a real Docker daemon)
	ARTEX_SANDBOX_DOCKER_TEST=1 $(GO) test ./sandbox/... -v -count=1

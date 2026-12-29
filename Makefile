# ==============================================================================
# AHS Inspector — Makefile (Docker-First)
# ==============================================================================
# Default: make help
.DEFAULT_GOAL := help

# Compose files
COMPOSE_DEV  := docker compose -f docker-compose.dev.yaml
COMPOSE_STD  := docker compose -f docker-compose.yml
COMPOSE_PROD := docker compose -f docker-compose.prod.yaml

# Optional overrides (e.g. `make cli FILE=sample_ilo5.ahs LANG=it`)
IMAGE_TAG    ?= local
PLATFORMS    ?= linux/amd64,linux/arm64
LANG         ?= en
FILE         ?=
REF          ?= $(shell git rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)

# Local image names
BACKEND_IMG  := ahs-inspector-backend:$(IMAGE_TAG)
FRONTEND_IMG := ahs-inspector-frontend:$(IMAGE_TAG)

.PHONY: help \
	dev-up dev-down dev-restart dev-rebuild dev-logs dev-ps dev-shell-backend dev-shell-frontend \
	up down restart rebuild logs ps \
	prod-pull prod-up prod-down prod-logs prod-ps \
	test test-backend test-desktop-backend build-frontend check-desktop-configs scan-fs cli \
	docker-build docker-build-backend docker-build-frontend docker-build-multiarch \
	desktop-build-frontend desktop-sidecar-linux desktop-build-native desktop-release-ci \
	clean-desktop clean-docker

help: ## Show this help message
	@awk 'BEGIN {FS = ":.*##"; printf "\n\033[1mAHS Inspector — Available Commands\033[0m\n"} \
		/^[a-zA-Z0-9_.-]+:.*?##/ { printf "  \033[36m%-26s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
	@echo ""

##@ Docker — Development (hot-reload: docker-compose.dev.yaml)

dev-up: ## Start dev stack in background
	$(COMPOSE_DEV) up -d

dev-down: ## Stop and remove dev containers
	$(COMPOSE_DEV) down

dev-restart: ## Restart dev containers
	$(COMPOSE_DEV) restart

dev-rebuild: ## Rebuild and restart dev stack (pick up Dockerfile/deps changes)
	$(COMPOSE_DEV) up --build -d --force-recreate

dev-logs: ## Follow dev container logs
	$(COMPOSE_DEV) logs -f

dev-ps: ## Show dev container status
	$(COMPOSE_DEV) ps

dev-shell-backend: ## Open shell inside backend dev container
	$(COMPOSE_DEV) exec backend sh

dev-shell-frontend: ## Open shell inside frontend dev container
	$(COMPOSE_DEV) exec frontend sh

##@ Docker — Standard Local Stack (docker-compose.yml)

up: ## Start local stack (build if needed)
	$(COMPOSE_STD) up -d

down: ## Stop and remove local stack containers
	$(COMPOSE_STD) down

restart: ## Restart local stack
	$(COMPOSE_STD) restart

rebuild: ## Rebuild and restart local stack from scratch
	$(COMPOSE_STD) up --build -d --force-recreate

logs: ## Follow local stack logs
	$(COMPOSE_STD) logs -f

ps: ## Show local stack status
	$(COMPOSE_STD) ps

##@ Docker — Production (GHCR images: docker-compose.prod.yaml)

prod-pull: ## Pull pre-built GHCR images (use IMAGE_TAG=v0.2.0)
	IMAGE_TAG=$(IMAGE_TAG) $(COMPOSE_PROD) pull

prod-up: ## Start production stack from GHCR images
	IMAGE_TAG=$(IMAGE_TAG) $(COMPOSE_PROD) up -d

prod-down: ## Stop and remove production stack
	$(COMPOSE_PROD) down

prod-logs: ## Follow production stack logs
	$(COMPOSE_PROD) logs -f

prod-ps: ## Show production stack status
	$(COMPOSE_PROD) ps

##@ Tests, Checks & CLI (inside Docker)

test: test-backend build-frontend check-desktop-configs ## Run backend tests, frontend build, and desktop config checks

test-backend: ## Run full backend pytest suite in Docker
	$(COMPOSE_DEV) exec -T backend pytest -v

test-desktop-backend: ## Run desktop-mode backend tests only in Docker
	$(COMPOSE_DEV) exec -T backend pytest -v tests/test_desktop_mode.py

build-frontend: ## Verify frontend TypeScript + Vite build inside Docker
	docker build --target builder -t ahs-frontend-builder ./frontend
	docker run --rm ahs-frontend-builder npm run build

check-desktop-configs: ## Validate Tauri JSON/TOML, workflow YAML, and Python entrypoints
	python3 -c "import json, tomllib, py_compile; \
		json.load(open('src-tauri/tauri.conf.json')); \
		json.load(open('src-tauri/capabilities/default.json')); \
		tomllib.load(open('src-tauri/Cargo.toml', 'rb')); \
		py_compile.compile('backend/desktop_entry.py', doraise=True); \
		py_compile.compile('backend/build_sidecar.py', doraise=True); \
		print('Desktop configs & Python entrypoints OK')"
	ruby -ryaml -e "YAML.load_file('.github/workflows/desktop-release.yml'); puts 'Workflow YAML OK'"

scan-fs: ## Run Trivy filesystem vulnerability/secret scan via Docker
	docker run --rm -v "$$PWD:/repo:ro" aquasec/trivy:latest fs \
		--scanners vuln,misconfig,secret \
		--severity HIGH,CRITICAL \
		--ignore-unfixed \
		--exit-code 1 \
		/repo

cli: ## Analyze a file in ./samples/ (usage: make cli FILE=sample_ilo5.ahs LANG=it)
	@test -n "$(FILE)" || (echo "Error: specify FILE=<name>.ahs (inside ./samples/)" && exit 1)
	$(COMPOSE_STD) run --rm backend python -m app.parser.cli /samples/$(FILE) --lang $(LANG)

##@ Docker Image Builds

docker-build: docker-build-backend docker-build-frontend ## Build local backend and frontend Docker images

docker-build-backend: ## Build backend Docker image (IMAGE_TAG=local)
	docker build -t $(BACKEND_IMG) ./backend

docker-build-frontend: ## Build frontend Docker image (IMAGE_TAG=local)
	docker build -t $(FRONTEND_IMG) ./frontend

docker-build-multiarch: ## Build multi-arch images with Buildx (no push)
	docker buildx build --platform $(PLATFORMS) -t $(BACKEND_IMG) ./backend
	docker buildx build --platform $(PLATFORMS) -t $(FRONTEND_IMG) ./frontend

##@ Desktop Stand-Alone (Tauri v2 + Python 3.15 Sidecar)

desktop-build-frontend: ## Build frontend/dist inside Docker and copy it to host
	docker build --target builder -t ahs-frontend-builder ./frontend
	@rm -rf frontend/dist
	@cid=$$(docker create ahs-frontend-builder); \
		docker cp "$$cid:/app/dist" ./frontend/dist; \
		docker rm "$$cid" >/dev/null
	@echo "Copied built frontend to ./frontend/dist"

desktop-sidecar-linux: ## Build Linux PyInstaller --onedir sidecar inside Docker (Python 3.15)
	docker build --target ksc-builder -t ahs-ksc-builder ./backend
	@rm -rf backend/.generated-desktop
	@cid=$$(docker create ahs-ksc-builder); \
		docker cp "$$cid:/generated" ./backend/.generated-desktop; \
		docker rm "$$cid" >/dev/null
	docker run --rm -v "$$PWD:/work" -w /work python:3.15-slim sh -c "\
		apt-get update && apt-get install -y --no-install-recommends binutils gcc libc6-dev && \
		rm -rf /var/lib/apt/lists/* && \
		pip install --no-cache-dir -r backend/requirements-desktop.txt && \
		python backend/build_sidecar.py --generated-dir backend/.generated-desktop --out src-tauri/resources/sidecar"
	@rm -rf backend/.generated-desktop
	@echo "Linux sidecar ready in src-tauri/resources/sidecar/"

desktop-build-native: ## Build Tauri app natively on current OS (requires rustc, cargo, ksc, python3)
	@command -v cargo >/dev/null 2>&1 || (echo "Error: cargo/rustc not installed. Use 'make desktop-release-ci' for cloud builds." && exit 1)
	@command -v ksc >/dev/null 2>&1 || (echo "Error: kaitai-struct-compiler (ksc) not installed." && exit 1)
	cd frontend && npm install --no-audit --no-fund && npm run build
	python3 backend/build_sidecar.py --out src-tauri/resources/sidecar
	cd src-tauri && cargo tauri build

desktop-release-ci: ## Trigger native macOS arm64 / Windows x64 / Linux x86_64 release workflow via gh CLI
	@command -v gh >/dev/null 2>&1 || (echo "Error: GitHub CLI (gh) not installed." && exit 1)
	gh workflow run desktop-release.yml --ref $(REF)

##@ Cleanup

clean-desktop: ## Remove generated desktop build artifacts (frontend/dist, sidecar, target)
	rm -rf frontend/dist src-tauri/target backend/.generated-desktop
	find src-tauri/resources/sidecar -mindepth 1 ! -name '.gitkeep' -exec rm -rf {} +

clean-docker: ## Stop dev/local stacks and remove unused volumes/orphans
	$(COMPOSE_DEV) down --remove-orphans
	$(COMPOSE_STD) down --remove-orphans

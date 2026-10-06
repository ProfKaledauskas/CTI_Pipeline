# Only requirement: Docker (with the compose plugin).
COMPOSE     = docker compose
COMPOSE_DEV = docker compose -f docker-compose.yaml -f docker-compose.dev.yaml

.PHONY: up dev down logs psql reset-db

# Full stack, production-like → http://localhost:8000
up: .env
	$(COMPOSE) up --build -d
	@echo "Dashboard: http://localhost:8000"

# Dev: backend hot reload (:8000) + Vite HMR (:5173)
dev: .env
	$(COMPOSE_DEV) up --build

down:
	$(COMPOSE_DEV) down

logs:
	$(COMPOSE) logs -f web

psql:
	$(COMPOSE) exec postgres psql -U intel -d intel_pipeline

# Drops all data (Postgres + ATT&CK cache)
reset-db:
	$(COMPOSE_DEV) down -v

.env:
	cp .env.example .env
	@echo "Created .env from .env.example — edit it to add API keys."

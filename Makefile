COMPOSE := docker compose --env-file .env -f deploy/docker-compose.yml
PY_MOCK := mcp-servers/.venv/bin

.PHONY: help env keys up infra down clean logs ps test test-gateway test-mock test-policies test-agents token demo-phase0 demo-support demo-ticket demo-mvp demo-injection admin

help:  ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

env:  ## Create .env from .env.example if missing
	@test -f .env || (cp .env.example .env && echo "created .env from .env.example")

keys:  ## Generate dev agent keypairs and render the Keycloak realm
	@bash scripts/gen-agent-keys.sh

up: env keys  ## Build and start the full local stack
	$(COMPOSE) up -d --build --wait

infra: env keys  ## Start only infrastructure (postgres, keycloak, opa, jaeger)
	$(COMPOSE) up -d --wait postgres keycloak opa jaeger

down:  ## Stop the stack (keeps data)
	$(COMPOSE) down

clean:  ## Stop the stack and delete volumes
	$(COMPOSE) down -v

logs:  ## Tail logs (SERVICE=name to filter)
	$(COMPOSE) logs -f $(SERVICE)

ps:  ## Show service status
	$(COMPOSE) ps

token:  ## Print decoded token claims for AGENT (default support-agent)
	@bash scripts/agent-token.sh $${AGENT:-support-agent} --claims

test: test-policies test-mock test-agents test-gateway  ## Run all tests

test-gateway:  ## Gateway tests (needs Docker for Testcontainers)
	cd gateway && ./mvnw -q test

test-mock:  ## Mock MCP server tests
	@test -x $(PY_MOCK)/pytest || (python3 -m venv mcp-servers/.venv && $(PY_MOCK)/pip install -q -e "mcp-servers[dev]")
	$(PY_MOCK)/pytest -q mcp-servers/tests

test-agents:  ## Agent runtime and Support Agent tests (offline)
	@test -x agents/.venv/bin/pytest || (python3 -m venv agents/.venv && agents/.venv/bin/pip install -q -e "agents[dev]")
	agents/.venv/bin/pytest -q agents/tests

test-policies:  ## Rego unit tests (runs OPA in Docker)
	docker run --rm --platform linux/amd64 -v "$(CURDIR)/policies:/policies:ro" openpolicyagent/opa:1.2.0 test /policies

demo-phase0:  ## Allowed call vs denied call through the gateway, then the audit rows (needs `make up`)
	@bash scripts/demo-phase0.sh

demo-support:  ## Support Agent vs. the poisoned ticket (RUNS=n, MODEL=naive|claude; needs `make up`)
	@bash scripts/demo-support.sh

demo-ticket:  ## A new ticket triggers the Support Agent via outbox -> dispatcher -> runner (needs `make up`)
	@bash scripts/demo-ticket.sh

demo-mvp:  ## Flagship scenario: injection -> deny -> analyst proposes -> admin approves -> gateway enforces
	@bash scripts/demo-mvp.sh

admin:  ## Administrator CLI, e.g. `make admin ARGS="list"` or `ARGS="approve <id>"`
	@bash scripts/shield-admin.sh $(ARGS)

demo-injection:  ## An analyst that obeys injected instructions still cannot act (needs `make up`)
	@bash scripts/demo-injection.sh

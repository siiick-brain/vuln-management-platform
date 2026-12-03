.PHONY: lint type test test-pg openapi up down

lint:
	ruff check . && ruff format --check .

type:
	mypy app

test:
	pytest -m portable

test-pg:
	pytest

openapi:
	python -c "import json; from app.main import create_app; print(json.dumps(create_app().openapi(), indent=2, sort_keys=True))" > docs/openapi.json

up:
	docker compose up -d --wait

down:
	docker compose down

PYTHON ?= python3

.PHONY: demo demo-down

# The demo runs as its own Compose project so resetting it never touches the `make up` database.
demo demo-down: export COMPOSE_PROJECT_NAME := vmp-demo

# Starts from an empty database (alias links from an earlier run would change the story),
# builds the image, starts PostgreSQL and the API on 127.0.0.1, then runs the reviewer story.
demo:
	docker compose down --volumes --remove-orphans
	docker compose up -d --build --wait
	$(PYTHON) demo/run_demo.py

# Stops the demo stack and drops its database.
demo-down:
	docker compose down --volumes --remove-orphans

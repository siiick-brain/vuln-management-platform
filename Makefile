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

# Builds the image, starts PostgreSQL and the API on 127.0.0.1, then runs the reviewer story.
demo:
	docker compose up -d --build --wait
	$(PYTHON) demo/run_demo.py

# Stops the stack and drops the demo database.
demo-down:
	docker compose down --volumes --remove-orphans

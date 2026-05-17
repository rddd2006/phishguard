.PHONY: setup train backend dashboard test lint clean

PYTHON ?= python3

setup:
	$(PYTHON) -m venv .venv
	. .venv/bin/activate && pip install -r backend/requirements.txt
	. .venv/bin/activate && pip install -r ml/requirements.txt
	cd dashboard && npm install
	mkdir -p data/raw backend/app/artifacts
	test -f .env || cp .env.example .env
	@echo "\n✅  Setup complete. Edit .env before running."

train:
	. .venv/bin/activate && $(PYTHON) ml/train.py

backend:
	. .venv/bin/activate && uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000

dashboard:
	cd dashboard && npm run dev

test:
	. .venv/bin/activate && pytest backend/app/tests -v

lint:
	. .venv/bin/activate && ruff check .
	. .venv/bin/activate && black --check .

format:
	. .venv/bin/activate && ruff check . --fix
	. .venv/bin/activate && black .

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null; true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null; true
	find . -name "*.pyc" -delete 2>/dev/null; true
	@echo "✅  Cleaned."

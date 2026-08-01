.PHONY: lint format test test-unit test-contract test-integration test-eval core-dev core-pin

lint:
	uv run --extra dev ruff check cyber_exposure/ tests/ scripts/

format:
	uv run --extra dev ruff format cyber_exposure/ tests/ scripts/

test:
	uv run --extra dev pytest tests/unit tests/contract tests/eval -q

test-unit:
	uv run --extra dev pytest tests/unit -q

test-contract:
	uv run --extra dev pytest tests/contract -q

test-eval:
	uv run --extra dev pytest tests/eval -q

test-integration:
	uv run --extra dev pytest tests/integration -q --timeout=120

# Local development against the sibling core checkout (editable install).
# While the override is active, run everything via `uv run --no-sync ...` —
# a plain `uv run` auto-syncs and silently reverts the override.
core-dev:
	uv sync --extra dev
	uv pip install -e ../deepsense-core-engine
	@echo "Editable core override active. Use 'uv run --no-sync ...' until 'make core-pin'."
	@uv run --no-sync python -c "import src; print('src resolves from:', src.__file__)"

# Restore the pinned core git dependency from pyproject/uv.lock.
core-pin:
	uv sync --extra dev
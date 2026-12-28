# friday-engine

The Python part of Friday: URL checks, risk scoring, storage, and the adapters for the local AI and the optional reputation lookups. See [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

## Setup

```sh
cd engine
uv sync            # creates .venv and installs the dev tools from uv.lock
```

## Commands

```sh
uv run friday ui               # start the local API and open the dashboard
uv run friday check <address>  # check one address (exit code 1 if suspicious)
uv run friday install-host     # let the Chrome extension talk to Friday
```

Set `FRIDAY_DATA_DIR` to keep the database somewhere else, for example while testing.

## Checks

```sh
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
```

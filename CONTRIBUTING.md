# Contributing

## Setup

```bash
git clone https://github.com/r0zx/mwavs.git
cd mwavs
python -m venv venv
pip install -r requirements.txt
pip install -e .
```

## Running Tests

```bash
pytest -v
```

## Adding a Plugin

1. Add a new module under `mwavs/plugins/` subclassing `BasePlugin` (`mwavs/plugins/base.py`).
2. Use the shared `RequestWrapper` and `ResponseWrapper` helpers.
3. Add unit or demo-server tests in `tests/`.

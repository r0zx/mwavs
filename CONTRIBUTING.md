# Contributing

## Setup

```bash
git clone https://github.com/r0zx/mwavs.git
cd mwavs
python -m venv venv
pip install -r requirements.txt
```

## Running Tests

```bash
PYTHONPATH=mwavs-main-original pytest mwavs-main-original/tests -v
```

## Adding a Plugin

1. Add a new module under `mwavs-main-original/mwavs/plugins/` subclassing `BasePlugin` (`mwavs/plugins/base.py`).
2. Use the shared `RequestWrapper` and `ResponseWrapper` helpers.
3. Add unit tests in `mwavs-main-original/tests/` using `responses` for HTTP mocking.

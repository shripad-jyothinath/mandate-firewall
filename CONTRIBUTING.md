# Contributing

## Setup

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## What is easy to add

- **A new object kind.** It belongs in authority-closure first: parser, effect
  mapping, tests, corpus case. Then add a scenario here if it has an
  interesting failure mode.
- **A new violation code.** Add the check to authority-closure, then surface it
  in a scenario and a test. Keep codes lowercase and dot-separated.
- **A receipt field.** It must be added to the canonical body and covered by a
  tamper test.
- **A deployment adapter.** A persistent session store or a key loader is
  welcome as an optional module. Keep the in-memory path working.

## Rules

- A deny must have at least one code and a readable reason.
- A new allow path needs a test that a nearby attack is still denied.
- Do not add a runtime dependency without a reason in the pull request.
- Run `pytest` and `mandate-firewall demo` before opening a pull request.
- Security issues go through [SECURITY.md](SECURITY.md), not the issue tracker.

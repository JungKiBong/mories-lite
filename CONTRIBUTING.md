# Contributing to Mories Lite

Thank you for your interest in contributing to **Mories Lite**!

## Core Engineering Principles

1. **Zero-Dependency Stdlib Core**: `src/mories_lite/` core storage, bi-temporal C3 gate, 0-LLM deterministic auditing, Markdown Wiki View export, 0-token pull hooks, and migration must run on pure Python `>=3.10` standard library without Docker or mandatory third-party packages.
2. **Fail-Closed by Default**: Uncalibrated verifiers abstain (`certified=False`), symlink/path traversals are rejected, encrypted DBs refuse unflagged plaintext export, and `dream_audit` / `collab_conflict` never auto-mutate active memory (`auto_mutated=False`).
3. **Evidence Over Hype**: Any benchmark or retrieval claim must include a reproducible script under `benchmarks/` and honest scope/limitation notes.

## Development Setup

```bash
pip install -e ".[dev]"
pytest -q tests/test_oss_mories_lite.py
```

### Pure-Stdlib Verification (Required for All PRs)

```bash
python examples/01_quickstart.py
python examples/02_zero_token_hooks.py
python examples/03_self_audit_and_wiki.py
```

## License

By contributing, you agree that your contributions will be licensed under the **Apache License 2.0**.

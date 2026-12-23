# Contributing to IntentGate

Thank you for your interest in IntentGate!

## Development setup

1. Clone the repository and create a virtual environment with dev dependencies:
   ```bash
   make install
   ```
   Or manually:
   ```bash
   python -m venv .venv
   # Linux/macOS: source .venv/bin/activate
   # Windows: .venv\Scripts\Activate.ps1
   pip install -e ".[dev]"
   ```

2. Run the linter and tests:
   ```bash
   make lint
   make test
   ```

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):
- `feat: ...` for new features
- `fix: ...` for bug fixes
- `docs: ...` for documentation changes
- `test: ...` for adding or updating tests
- `chore: ...` for maintenance tasks

## Testing requirements

- All pull requests must pass `make lint` and `make test`.
- Changes touching `apply` or `verifier` logic **must** include unit tests covering both success and failure/fail-closed cases.
- Never run live firewall commands (`nft`, `iptables`, `ip netns`) in automated unit tests or CI.

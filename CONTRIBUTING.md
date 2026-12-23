# Contributing to IntentGate

## Status

IntentGate is pre-alpha (version 0.0.1). Contributions to documentation, unit tests, and small fixes are welcome. Changes to `verifier/` or `apply/` logic require an issue discussion before opening a pull request.

## Setup

Install Python 3.11 or newer, clone the repository, and install dependencies into `.venv`:

```bash
git clone https://github.com/Amin-Patel/IntentGate.git
cd IntentGate
make install
```

Activate the virtual environment:

- **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  ```
- **Windows PowerShell:**
  ```powershell
  .venv\Scripts\Activate.ps1
  ```

## Safety rules for contributors

- Never run firewall-changing commands (`nft`, `iptables`, `ip netns`, `ip link`, or `sudo`) on your host machine. Use an isolated Ubuntu VM or the namespace lab.
- Never commit `.env`, API keys, tokens, real traffic logs, or IP addresses other than lab addresses (`10.0.0.2`, `10.0.0.3`).
- Automated tests must not modify firewall or network state on the machine running them. Mark any future lab-only tests with a pytest marker skipped by CI.

## Running checks

```bash
make lint
make test
make clean
```

CI runs `ruff` and `pytest` on Python 3.11 and 3.12 for every push and pull request.

## Branches and commits

Create feature branches from `main` using `feat/`, `fix/`, or `docs/` prefixes. Write commit messages using Conventional Commits:

- `feat(verifier): encode first-match ordering`
- `fix(cli): exit non-zero on missing flag`
- `docs: clarify replay scope`

## Pull requests

Describe what changed and why, and link the relevant item in [docs/scope.md](docs/scope.md) or [THREAT_MODEL.md](THREAT_MODEL.md). Any change touching `apply/`, `verifier/`, or `intent/` must include unit tests and, if risk changes, an updated entry in [THREAT_MODEL.md](THREAT_MODEL.md).

## Code style

- `ruff` with line length 100
- Type hints on all public functions
- Docstrings on all public modules, classes, and functions

## Documentation

Behavior changes must update the matching file in `docs/`. Any scope change must update [docs/scope.md](docs/scope.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [docs/limitations.md](docs/limitations.md) in the same pull request.

## Security issues

Follow [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## Code of conduct

Be respectful, direct, and specific in code reviews and issue discussions. Focus critiques on code, models, and evidence rather than people.

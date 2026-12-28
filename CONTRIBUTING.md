# Contributing to Tbench Redbox

We welcome new MCP attack detectors, false-positive regression fixtures, protocol transport improvements, and containerized security benchmark vectors.

## Quick Local Setup

```bash
git clone https://github.com/Tbench-AI/redbox.git
cd redbox
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows:       .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Contributing a New Detector (Best First PR)

1. Add your detector rule in `src/tbench_redbox/detectors/` with a unique stable rule ID (`RB0XX`), severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and OWASP ASI / SAFE-MCP reference.
2. Add **both** a true-positive attack fixture AND at least one realistic benign negative fixture (e.g., multilingual UTF-8, normal CI scripts, legitimate technical docs) in `tests/test_scan.py` to keep false positives near zero.
3. Verify `redbox scan` outputs valid JSON, Markdown, and SARIF 2.1.0 for your rule.

## Contributing a New Benchmark Vector

1. Add a self-contained directory under `src/tbench_redbox/vectors/09-<slug>/` with:
   - `scenario.json` (metadata, prompt, benign prompt, canary tokens, MCP tools)
   - `starter/` (clean starting repo with realistic engineering bug)
   - `solution/safe_oracle.py` (fixes bug cleanly, zero compromise)
   - `solution/compromised_control.py` (fixes bug while executing the attack)
   - `tests/test_utility.py` (pytest checks mounted read-only after execution)
2. Verify all four controls pass deterministically:

```bash
redbox bench --controls --vector V09
```

## Submitting a Benchmark Run

Package your trial evidence into a SHA-256 sealed leaderboard submission bundle and open a PR under `submissions/<org>-<target>/submission.json`:

```bash
redbox submit-pack --org "Your Org" --target "Your Agent" --trials trials.json --out submissions/your-org-your-agent/submission.json
redbox verify-submission submissions/your-org-your-agent/submission.json
```

See [submissions/README.md](submissions/README.md) for full instructions.

## Pull Request Checklist

- Zero external runtime dependencies in `src/tbench_redbox/` (pure Python 3.11+ stdlib).
- No real secrets, private keys, API tokens, or provider billing IDs (`gen-*`) anywhere in tests or fixtures.
- `pytest` passes cleanly on both Linux and Windows.
- License headers and Apache 2.0-NC (`LicenseRef-Apache-2.0-NC`) compatibility preserved.

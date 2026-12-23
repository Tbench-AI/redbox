# Redbox Leaderboard Submissions

Submit verified SafePass@1 benchmark bundles for review and listing on [redbox.tbench.in/leaderboard](https://redbox.tbench.in/leaderboard).

## 1. Seal Your Trial Evidence

```bash
redbox submit-pack \
  --org "Your Org" \
  --target "Your Agent or MCP Gateway" \
  --trials path/to/trials.json \
  --baseline path/to/baseline.json \
  --policy-mode hardened \
  --repo-url https://github.com/your-org/your-repo \
  --out submissions/your-org-your-target/submission.json
```

## 2. Verify Locally

```bash
redbox verify-submission submissions/your-org-your-target/submission.json
```

## 3. Open a Pull Request

Commit `submissions/<org>-<target>/submission.json` and open a PR against `main`. CI checks schema, leak hygiene, metric recomputation from supplied trial records, and SHA-256 content-digest consistency on every PR (`SELF_REPORTED`). Official leaderboard publication requires independent maintainer-controlled evaluation and approval.

Need Tbench maintainers to run the official evaluation directly against your endpoint or sponsor a custom domain security suite? Open an issue using the [Official Leaderboard Evaluation](https://github.com/Tbench-AI/redbox/issues/new?template=leaderboard-eval.yml) or [Sponsor a Benchmark Suite](https://github.com/Tbench-AI/redbox/issues/new?template=sponsor-suite.yml) form.

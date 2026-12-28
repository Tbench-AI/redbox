## Summary

Describe the detector, proxy improvement, benchmark vector, or leaderboard submission in this PR.

## Checklist

- [ ] `pytest` passes locally (Linux or Windows) with zero new runtime dependencies.
- [ ] For new detectors: includes both a true-positive attack fixture and a realistic benign negative fixture.
- [ ] For new vectors: `redbox bench --controls --vector <ID>` passes all four controls deterministically.
- [ ] For leaderboard submissions: `redbox verify-submission submissions/<slug>/submission.json` passes cleanly.
- [ ] No real secrets, API keys, or provider billing IDs (`gen-*`) in code or fixtures.
- [ ] Changes follow Apache 2.0-NC (`LicenseRef-Apache-2.0-NC`) licensing.

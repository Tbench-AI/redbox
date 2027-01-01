import json
from pathlib import Path
from tbench_redbox.cli import main
from tbench_redbox.policy_lint import lint_policy_text


def test_policy_lint_catches_bad_regex_and_wildcards():
    bad = """
[tools]
allow = ["*"]
deny = ["*"]
blocked_patterns = ["[unclosed"]
max_bytes = 0
"""
    res = lint_policy_text(bad)
    codes = {i["code"] for i in res["issues"]}
    assert res["ok"] is False
    assert {"POL004", "POL005", "POL006", "POL007"}.issubset(codes)


def test_policy_lint_cli_clean_and_strict(tmp_path: Path, capsys):
    p = tmp_path / "redbox.policy.toml"
    p.write_text('[filesystem]\nallow = ["/workspace"]\nmax_bytes = 65536\n', encoding="utf-8")
    assert main(["lint-policy", str(p), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["warning_count"] == 0

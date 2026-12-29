"""Validation tests for GitHub Marketplace Action (`action.yml`) and Homebrew formula packaging."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_github_marketplace_action_yml_has_required_metadata_and_safe_env_handling() -> None:
    action = ROOT / "action.yml"
    assert action.is_file()
    text = action.read_text(encoding="utf-8")
    for required in ("name:", "description:", "inputs:", "runs:", 'using: "composite"', "RB_CMD:", "redbox verify-pins"):
        assert required in text
    # Inputs must be passed via env variables, never interpolated directly into shell run commands
    assert 'redbox scan "${{' not in text
    assert 'redbox audit "${{' not in text


def test_homebrew_formula_template_is_well_formed() -> None:
    formula = ROOT / "packaging" / "homebrew" / "tbench-redbox.rb"
    assert formula.is_file()
    text = formula.read_text(encoding="utf-8")
    assert "class TbenchRedbox < Formula" in text
    assert "virtualenv_install_with_resources" in text
    assert "redbox --version" in text
    assert "redbox scan demo:clean" in text

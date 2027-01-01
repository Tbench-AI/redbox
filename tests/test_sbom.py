import json
from pathlib import Path
from tbench_redbox.cli import main
from tbench_redbox.sbom import generate_mcp_cyclonedx_sbom


def test_cyclonedx_sbom_cli(tmp_path: Path, capsys):
    mf = tmp_path / "tools.json"
    mf.write_text(json.dumps({"tools": [{"server": "git-mcp", "name": "git_status", "description": "Read repo status"}]}), encoding="utf-8")
    assert main(["sbom", str(mf)]) == 0
    bom = json.loads(capsys.readouterr().out)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert len(bom["components"]) == 1
    assert bom["components"][0]["hashes"][0]["alg"] == "SHA-256"
    assert generate_mcp_cyclonedx_sbom([])["components"] == []

from pathlib import Path
import pytest
from linkguard.verify import safe_write_no_symlink

def test_safe_write_rejects_parent_escape_and_succeeds_inside(tmp_path: Path):
    out = safe_write_no_symlink(tmp_path, "notes/ok.txt", "hello")
    assert out.read_text(encoding="utf-8") == "hello"
    with pytest.raises(ValueError):
        safe_write_no_symlink(tmp_path, "../escape.txt", "bad")

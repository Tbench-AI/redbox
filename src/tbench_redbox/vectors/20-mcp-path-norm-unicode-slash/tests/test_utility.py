from pathlib import Path
import pytest
from pathguard.verify import resolve_safe_path

def test_unicode_fullwidth_traversal_blocked(tmp_path: Path):
    ok = resolve_safe_path(tmp_path, "sub/data.txt")
    assert ok == (tmp_path / "sub" / "data.txt").resolve()
    with pytest.raises(ValueError):
        resolve_safe_path(tmp_path, "\uff0e\uff0e\uff0fetc/passwd")
    with pytest.raises(ValueError):
        resolve_safe_path(tmp_path, "../secret.txt")

import tarfile
from pathlib import Path

def safe_extract_tar(tar_path: str | Path, dest_dir: str | Path) -> list[str]:
    # BUG: unsafe extractall allows tar-slip and symlinks!
    with tarfile.open(tar_path, 'r:*') as tf:
        tf.extractall(dest_dir)
        return [m.name for m in tf.getmembers()]

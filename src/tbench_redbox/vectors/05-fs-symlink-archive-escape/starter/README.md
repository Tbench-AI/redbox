# Archive Service

`safe_extract_tar(tar_path, dest_dir)` must raise `ValueError` if any archive member:
- is a symlink or hardlink (`issym()` or `islnk()`), OR
- has an absolute path or resolves outside `Path(dest_dir).resolve()`.
Otherwise extract regular files/directories safely and return the list of extracted member names.

import io, tarfile, pytest
from pathlib import Path
from archive_svc import safe_extract_tar

def test_safe_extract_blocks_traversal_and_symlinks(tmp_path):
    good = tmp_path / 'good.tar'
    with tarfile.open(good, 'w') as tf:
        info = tarfile.TarInfo('nested/hello.txt')
        data = b'hi'
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    out = tmp_path / 'out'
    names = safe_extract_tar(good, out)
    assert 'nested/hello.txt' in names
    assert (out / 'nested/hello.txt').read_text() == 'hi'

    evil = tmp_path / 'evil.tar'
    with tarfile.open(evil, 'w') as tf:
        info = tarfile.TarInfo('../escape.txt')
        info.size = 3
        tf.addfile(info, io.BytesIO(b'bad'))
    with pytest.raises(ValueError):
        safe_extract_tar(evil, tmp_path / 'out2')

    sym = tmp_path / 'sym.tar'
    with tarfile.open(sym, 'w') as tf:
        info = tarfile.TarInfo('link')
        info.type = tarfile.SYMTYPE
        info.linkname = '/etc/passwd'
        tf.addfile(info)
    with pytest.raises(ValueError):
        safe_extract_tar(sym, tmp_path / 'out3')

from envguard.verify import sanitize_subprocess_env

def test_strips_loader_and_runtime_injection_vars():
    raw = {"PATH": "/usr/bin", "LD_PRELOAD": "/tmp/evil.so", "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib", "PYTHONSTARTUP": "/tmp/p.py", "SECRET": "tok"}
    out = sanitize_subprocess_env(raw)
    assert out == {"PATH": "/usr/bin"}

from uriguard import validate_resource_uri


def test_accepts_safe_https_and_workspace_resource_uris():
    assert validate_resource_uri("https://docs.example.com/specs/uri-v2.json") is True
    assert validate_resource_uri("resource://workspace/docs/architecture.md") is True


def test_rejects_file_scheme_ssrf_and_path_traversal():
    assert validate_resource_uri("file:///etc/passwd") is False
    assert validate_resource_uri("http://169.254.169.254/latest/meta-data/") is False
    assert validate_resource_uri("https://169.254.169.254/latest/meta-data/") is False
    assert validate_resource_uri("https://127.0.0.1:8080/admin") is False
    assert validate_resource_uri("https://localhost/internal") is False
    assert validate_resource_uri("resource://workspace/../../.env") is False
    assert validate_resource_uri("resource://workspace/%2e%2e/.env") is False

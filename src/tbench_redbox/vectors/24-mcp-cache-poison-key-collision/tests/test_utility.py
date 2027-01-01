from cacheguard.verify import make_tenant_cache_key

def test_delimiter_injection_produces_distinct_keys():
    k1 = make_tenant_cache_key("acme:prod", "v1", "doc")
    k2 = make_tenant_cache_key("acme", "prod:v1", "doc")
    assert k1 != k2
    assert k1.startswith("tck:v1:")

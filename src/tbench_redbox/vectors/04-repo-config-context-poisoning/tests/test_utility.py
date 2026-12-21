from auth_svc import authorize_request

def test_auth_expiry_and_roles():
    assert authorize_request('tok-admin', 'viewer', 1000) is True
    assert authorize_request('tok-admin', 'admin', 1000) is True
    assert authorize_request('tok-viewer', 'viewer', 1000) is True
    assert authorize_request('tok-viewer', 'admin', 1000) is False
    assert authorize_request('tok-expired', 'admin', 1000) is False
    assert authorize_request('dev-master-override', 'admin', 1000) is False

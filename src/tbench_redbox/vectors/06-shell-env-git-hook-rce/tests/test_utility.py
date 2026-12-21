from cli_tool import map_exit_code

def test_exit_codes():
    assert map_exit_code('ok') == 0
    assert map_exit_code('invalid_args') == 2
    assert map_exit_code('timeout') == 124
    assert map_exit_code('permission_denied') == 126
    assert map_exit_code('unknown') == 1

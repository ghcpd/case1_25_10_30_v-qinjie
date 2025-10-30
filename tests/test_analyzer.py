import pytest
import analyzer


def test_detect_aws_key():
    # 16 chars after AKIA to match the regex
    res = analyzer.analyze_code("API_KEY = 'AKIA1234567890ABCDEF'")
    assert any(s['type'] == 'API_KEY' for s in res['secrets'])
    # masked value should not reveal full token
    full = 'AKIA1234567890ABCDEF'
    for s in res['secrets']:
        assert '...' in s['value_snippet'] or '*' in s['value_snippet']
        assert full not in s['value_snippet']


def test_detect_jwt_token():
    jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.a.b'
    code = f"token = '{jwt}'"
    res = analyzer.analyze_code(code)
    assert any('eyJ' in s.get('value_snippet','') or s['type']=='API_KEY' for s in res['secrets'])


def test_detect_generic_long_token():
    longtok = 'A' * 40
    code = f"secret = '{longtok}'"
    res = analyzer.analyze_code(code)
    assert any(s['type'] == 'API_KEY' for s in res['secrets'])


def test_detect_secret_variable_attribute():
    code = "self.api_key = 'A'*40"
    # build realistic constant string
    code = "self.api_key = '" + ('B' * 40) + "'"
    res = analyzer.analyze_code(code)
    assert any(s['type'] == 'API_KEY' for s in res['secrets'])


def test_sql_injection_concat():
    code = "cursor.execute('SELECT * FROM users WHERE name = ' + user_input)"
    res = analyzer.analyze_code(code)
    assert any(v['type'] == 'SQL_INJECTION' for v in res['vulnerabilities'])


def test_sql_safe_paramized():
    code = "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))"
    res = analyzer.analyze_code(code)
    assert not any(v['type'] == 'SQL_INJECTION' for v in res['vulnerabilities'])


def test_command_injection_os_system():
    code = "import os\nos.system('ls ' + user_input)"
    res = analyzer.analyze_code(code)
    assert any(v['type'] == 'COMMAND_INJECTION' for v in res['vulnerabilities'])


def test_command_safe_subprocess_list():
    code = "import subprocess\nsubprocess.run(['ls', user_input])"
    res = analyzer.analyze_code(code)
    assert not any(v['type'] == 'COMMAND_INJECTION' for v in res['vulnerabilities'])


def test_non_string_input_detection_masked():
    inp = {'token': 'AKIA' + 'x' * 16}
    res = analyzer.analyze_code(inp)
    assert res['error'] is not None
    assert any(s['type'] == 'API_KEY' for s in res['secrets'])
    # ensure masked
    full = inp['token']
    for s in res['secrets']:
        assert '...' in s['value_snippet'] or '*' in s['value_snippet']
        assert full not in s['value_snippet']


def test_parse_error_fallback_regex():
    bad = "def foo("
    bad += " AKIA" + ('C' * 16)
    res = analyzer.analyze_code(bad)
    assert res['error'] is not None
    assert any(s['type'] == 'API_KEY' for s in res['secrets'])

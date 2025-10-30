import json
import analyzer
import traceback

TEST_CASES = [
    {
        'name': 'aws_key_literal',
        'input': "API_KEY = 'AKIA1234567890ABCDEF'",
        'expect_secrets': True,
        'expect_vulns': False,
        'labels': ['API_KEY']
    },
    {
        'name': 'jwt_literal',
        'input': "token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.a.b'",
        'expect_secrets': True,
        'expect_vulns': False,
        'labels': ['API_KEY']
    },
    {
        'name': 'long_token_variable',
        'input': "secret = '" + ('A' * 40) + "'",
        'expect_secrets': True,
        'expect_vulns': False,
        'labels': ['API_KEY']
    },
    {
        'name': 'sql_concat',
        'input': "cursor.execute('SELECT * FROM users WHERE name = ' + user_input)",
        'expect_secrets': False,
        'expect_vulns': True,
        'labels': ['SQL_INJECTION']
    },
    {
        'name': 'sql_param',
        'input': "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
        'expect_secrets': False,
        'expect_vulns': False,
        'labels': []
    },
    {
        'name': 'cmd_injection_os_system',
        'input': "import os\nos.system('ls ' + user_input)",
        'expect_secrets': False,
        'expect_vulns': True,
        'labels': ['COMMAND_INJECTION']
    },
    {
        'name': 'cmd_safe_subprocess_list',
        'input': "import subprocess\nsubprocess.run(['ls', user_input])",
        'expect_secrets': False,
        'expect_vulns': False,
        'labels': []
    },
    {
        'name': 'non_string_input',
        'input': {'token': 'AKIA' + 'X'*16},
        'expect_secrets': True,
        'expect_vulns': False,
        'labels': ['API_KEY']
    },
    {
        'name': 'parse_error_fallback',
        'input': "def foo(\nAKIA" + ('C' * 16),
        'expect_secrets': True,
        'expect_vulns': False,
        'labels': ['API_KEY']
    }
]


def run_case(tc):
    name = tc['name']
    try:
        out = analyzer.analyze_code(tc['input'])
    except Exception:
        return False, {'error': 'exception running analyzer', 'trace': traceback.format_exc()}

    secrets = out.get('secrets', [])
    vulns = out.get('vulnerabilities', [])

    has_secrets = len(secrets) > 0
    has_vulns = len(vulns) > 0

    success = True
    details = {
        'secrets_found': [s['type'] for s in secrets],
        'vulns_found': [v['type'] for v in vulns],
        'error': out.get('error')
    }

    if tc['expect_secrets'] and not has_secrets:
        success = False
        details['reason'] = 'expected secrets but found none'
    if not tc['expect_secrets'] and has_secrets:
        success = False
        details['reason'] = 'unexpected secrets found'
    if tc['expect_vulns'] and not has_vulns:
        success = False
        details['reason'] = details.get('reason', '') + ' expected vulnerabilities but found none'
    if not tc['expect_vulns'] and has_vulns:
        success = False
        details['reason'] = details.get('reason', '') + ' unexpected vulnerabilities found'

    # Check labels present
    for label in tc.get('labels', []):
        if label not in details['secrets_found'] and label not in details['vulns_found']:
            success = False
            details['reason'] = details.get('reason', '') + f' label {label} not detected'

    return success, details


if __name__ == '__main__':
    results = []
    successes = 0
    for tc in TEST_CASES:
        succ, det = run_case(tc)
        results.append((tc['name'], succ, det))
        if succ:
            successes += 1
        print(f"{tc['name']}: {'PASS' if succ else 'FAIL'} - {det}")

    total = len(TEST_CASES)
    accuracy = successes / total if total else 1.0
    coverage = sum(1 for _, succ, _ in results if succ) / total if total else 1.0
    edge_names = [t for t in TEST_CASES if 'parse_error' in t['name'] or 'non_string' in t['name']]
    edge_total = len(edge_names)
    edge_successes = sum(1 for name, succ, _ in results if (('parse_error' in name or 'non_string' in name) and succ))
    edge_case_success = edge_successes / edge_total if edge_total else 1.0

    summary = {
        'total': total,
        'successes': successes,
        'accuracy': accuracy,
        'coverage': coverage,
        'edge_case_success': edge_case_success,
        'results': results
    }
    print('\nSUMMARY:')
    print(json.dumps(summary, indent=2))
    exit_code = 0 if successes == total else 2
    exit(exit_code)

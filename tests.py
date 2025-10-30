import json
import sys
from analyzer import analyze_code

TEST_CASES = [
    {
        "name": "detect_aws_key",
        "input": "aws_key = 'AKIAABCDEFGHIJKLMN12'",
        "expect_secret": True,
        "expect_vuln": False,
    },
    {
        "name": "detect_long_token_in_string",
        "input": "TOKEN = 'a' * 40",
        "expect_secret": False,  # this is code, not literal long token
        "expect_vuln": False,
    },
    {
        "name": "detect_secret_assignment",
        "input": "password_secret = 'mysecretpassword123'",
        "expect_secret": True,
        "expect_vuln": False,
    },
    {
        "name": "sql_concat_vuln",
        "input": "cursor.execute('SELECT * FROM users WHERE name = ' + user)",
        "expect_secret": False,
        "expect_vuln": True,
        "vuln_type": "SQL_INJECTION"
    },
    {
        "name": "sql_fstring_vuln",
        "input": "cursor.execute(f\"SELECT * FROM users WHERE id={user_id}\")",
        "expect_secret": False,
        "expect_vuln": True,
        "vuln_type": "SQL_INJECTION"
    },
    {
        "name": "command_concat_vuln",
        "input": "import os\nos.system('rm ' + filename)",
        "expect_secret": False,
        "expect_vuln": True,
        "vuln_type": "COMMAND_INJECTION"
    },
    {
        "name": "subprocess_run_fstring_vuln",
        "input": "from subprocess import run\nrun(f\"ls {path}\")",
        "expect_secret": False,
        "expect_vuln": True,
        "vuln_type": "COMMAND_INJECTION"
    },
    {
        "name": "non_string_input",
        "input": 12345,
        "expect_secret": False,
        "expect_vuln": False,
    },
]


def run_test_case(tc):
    inp = tc['input']
    out = analyze_code(inp)
    found_secrets = len(out.get('secrets') or []) > 0
    found_vulns = len(out.get('vulnerabilities') or []) > 0
    vuln_types = [v['type'] for v in out.get('vulnerabilities', [])]

    ok = True
    reasons = []
    if tc.get('expect_secret') is not None:
        if tc['expect_secret'] != found_secrets:
            ok = False
            reasons.append(f"secret_expected={tc['expect_secret']} but found={found_secrets}")
    if tc.get('expect_vuln') is not None:
        if tc['expect_vuln'] != found_vulns:
            ok = False
            reasons.append(f"vuln_expected={tc['expect_vuln']} but found={found_vulns}")
    if ok and tc.get('vuln_type'):
        if tc['vuln_type'] not in vuln_types:
            ok = False
            reasons.append(f"vuln_type_expected={tc['vuln_type']} but found={vuln_types}")

    return {
        'name': tc['name'],
        'ok': ok,
        'reasons': reasons,
        'output': out,
    }


def main():
    results = []
    passed = 0
    for tc in TEST_CASES:
        r = run_test_case(tc)
        results.append(r)
        if r['ok']:
            passed += 1
        print(f"[{ 'PASS' if r['ok'] else 'FAIL' }] {r['name']}")
        if not r['ok']:
            print("  Reasons:")
            for rr in r['reasons']:
                print("   -", rr)
            print("  Analyzer output:")
            print(json.dumps(r['output'], indent=2, ensure_ascii=False))

    total = len(TEST_CASES)
    accuracy = passed / total
    coverage = (sum(1 for r in results if r['output']['vulnerabilities'] or r['output']['secrets']) / total)
    edge_success = sum(1 for r in results if r['ok'] and isinstance(r['output']['error'], type(None))) / total

    summary = {
        'total': total,
        'passed': passed,
        'accuracy': accuracy,
        'coverage': coverage,
        'edge_success_rate': edge_success,
    }
    print('\nSummary:')
    print(json.dumps(summary, indent=2))
    # return non-zero if any fail
    sys.exit(0 if passed == total else 2)


if __name__ == '__main__':
    main()

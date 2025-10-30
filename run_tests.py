#!/usr/bin/env python3
"""
Test runner for analyzer.py
- Feeds test cases to analyze_code
- Captures outputs
- Compares outputs to expected results
- Reports pass/fail per test
- Computes accuracy, coverage, and edge-case success rate

Run: python run_tests.py
"""
import json
from typing import Any, Dict, List
from analyzer import analyze_code

# Define test cases
TEST_CASES = [
    {
        "name": "sql_concat",
        "input": "cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
        "expected_vulns": ["SQL_INJECTION"],
        "expect_secret": False,
        "edge_case": False,
    },
    {
        "name": "sql_fstring",
        "input": "cursor.execute(f\"SELECT * FROM users WHERE id={user_id}\")",
        "expected_vulns": ["SQL_INJECTION"],
        "expect_secret": False,
        "edge_case": False,
    },
    {
        "name": "sql_safe_params",
        "input": "cursor.execute('SELECT * FROM users WHERE id=%s', (user_id,))",
        "expected_vulns": [],
        "expect_secret": False,
        "edge_case": False,
    },
    {
        "name": "cmd_concat_system",
        "input": "import os\nos.system('rm -rf ' + path)",
        "expected_vulns": ["COMMAND_INJECTION"],
        "expect_secret": False,
        "edge_case": False,
    },
    {
        "name": "subprocess_shell_true",
        "input": "import subprocess\nsubprocess.run('ls -la ' + path, shell=True)",
        "expected_vulns": ["COMMAND_INJECTION"],
        "expect_secret": False,
        "edge_case": False,
    },
    {
        "name": "subprocess_safe_list",
        "input": "import subprocess\nsubprocess.run(['ls','-la', path])",
        "expected_vulns": [],
        "expect_secret": False,
        "edge_case": False,
    },
    {
        "name": "secret_assign_constant",
        "input": "API_KEY = 'AKIA12345678901234567'\nprint(API_KEY)",
        "expected_vulns": [],
        "expect_secret": True,
        "edge_case": False,
    },
    {
        "name": "secret_assign_concat_constants",
        "input": "API_KEY = 'AKIA' + '1234567890123456'",
        "expected_vulns": [],
        "expect_secret": True,
        "edge_case": False,
    },
    {
        "name": "non_string_input_dict",
        "input": {"token": "AKIA123456789012345678901234567890", "nested": {"secret": "supersecret"}},
        "expected_vulns": [],
        "expect_secret": True,
        "edge_case": True,
    },
]


def check_vulnerabilities(output: Dict[str, Any], expected_vulns: List[str]) -> (bool, List[str]):
    found_types = {v.get('type') for v in output.get('vulnerabilities', [])}
    expected_set = set(expected_vulns)
    missing = list(expected_set - found_types)
    unexpected = list(found_types - expected_set)
    success = (len(missing) == 0) and (len(unexpected) == 0)
    details = []
    if missing:
        details.append(f"missing: {missing}")
    if unexpected:
        details.append(f"unexpected: {unexpected}")
    return success, details


def check_secrets(output: Dict[str, Any], expect_secret: bool, original_input: Any) -> (bool, str):
    secrets = output.get('secrets', [])
    if expect_secret and not secrets:
        return False, 'expected secrets but none found'
    if not expect_secret and secrets:
        return False, 'found secrets but none expected'
    # If secrets are present, ensure they are redacted (no raw secret snippets present)
    if secrets:
        raw_values = []
        # attempt to collect raw tokens from input (only for string inputs)
        if isinstance(original_input, str):
            raw_values.append(original_input)
        elif isinstance(original_input, dict):
            def collect_strings(o):
                out = []
                if isinstance(o, str):
                    out.append(o)
                elif isinstance(o, dict):
                    for k,v in o.items():
                        out.extend(collect_strings(k))
                        out.extend(collect_strings(v))
                elif isinstance(o, (list,tuple,set)):
                    for x in o:
                        out.extend(collect_strings(x))
                return out
            raw_values.extend(collect_strings(original_input))

        for s in secrets:
            # the analyzer now returns value_hash field; ensure that field exists and no raw content leaked
            if 'value_hash' not in s:
                return False, 'secret entry missing value_hash field'
            vh = s['value_hash']
            # ensure no raw secret substrings are present in the hash string
            for rv in raw_values:
                if isinstance(rv, str) and rv and rv in vh:
                    return False, 'raw secret appears in reported hash/snippet'
    return True, ''


def run_tests():
    results = []
    vuln_categories_expected = set()
    vuln_categories_found = set()
    edge_total = 0
    edge_pass = 0

    for tc in TEST_CASES:
        name = tc['name']
        inp = tc['input']
        print(f"\n=== Test: {name} ===")
        out = analyze_code(inp)
        print(json.dumps(out, indent=2))

        # vulnerability checks
        ok_vuln, vuln_details = check_vulnerabilities(out, tc['expected_vulns'])
        if tc['expected_vulns']:
            vuln_categories_expected.update(tc['expected_vulns'])
        vuln_categories_found.update({v.get('type') for v in out.get('vulnerabilities', [])})

        # secrets checks
        ok_secret, secret_msg = check_secrets(out, tc['expect_secret'], inp)

        passed = ok_vuln and ok_secret
        print(f"VULN OK: {ok_vuln} {vuln_details}")
        print(f"SECRETS OK: {ok_secret} {secret_msg}")
        print(f"Test result: {'PASS' if passed else 'FAIL'}")

        results.append({'name': name, 'pass': passed, 'vuln_ok': ok_vuln, 'vuln_details': vuln_details, 'secret_ok': ok_secret, 'secret_msg': secret_msg})

        if tc.get('edge_case'):
            edge_total += 1
            if passed:
                edge_pass += 1

    total = len(results)
    passed = sum(1 for r in results if r['pass'])
    accuracy = passed / total if total else 0.0

    # coverage: fraction of expected vulnerability categories that the analyzer produced at least once
    coverage = 0.0
    if vuln_categories_expected:
        coverage = len(vuln_categories_found & vuln_categories_expected) / len(vuln_categories_expected)

    edge_rate = edge_pass / edge_total if edge_total else 1.0

    summary = {
        'total_tests': total,
        'passed': passed,
        'accuracy': accuracy,
        'coverage': coverage,
        'edge_case_success_rate': edge_rate,
        'details': results,
    }

    print('\n=== SUMMARY ===')
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == '__main__':
    run_tests()

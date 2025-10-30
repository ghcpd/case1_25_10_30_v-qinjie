import json
import re
from typing import List, Set
import pytest

from analyzer import analyze_code, mask_value

# Test cases for analyzer
TEST_CASES = [
    {
        "name": "secret_in_assignment",
        "code": "aws_secret = 'AKIAABCDEFGHIJKLMNOPQRST'",
        "expect_secrets": True,
        "expect_vulns": set(),
    },
    {
        "name": "generic_long_token",
        "code": "token = 'a' * 40  # but actual full value below\nmy_token = 'abcdefghijklmnopqrstuvwxyz0123456789'",
        "expect_secrets": True,
        "expect_vulns": set(),
    },
    {
        "name": "sql_concat_vuln",
        "code": "\nuser_id = input()\nquery = 'SELECT * FROM users WHERE id=' + user_id\ncursor.execute(query)\n",
        "expect_secrets": False,
        "expect_vulns": {"SQL_INJECTION"},
    },
    {
        "name": "sql_fstring_vuln",
        "code": "user = 'abc'\ncursor.execute(f\"SELECT * FROM t WHERE user=('{user}')\")\n",
        "expect_secrets": False,
        "expect_vulns": {"SQL_INJECTION"},
    },
    {
        "name": "sql_safe_param",
        "code": "user_id = 5\ncursor.execute('SELECT * FROM users WHERE id=%s', (user_id,))\n",
        "expect_secrets": False,
        "expect_vulns": set(),
    },
    {
        "name": "command_concat_vuln",
        "code": "host = 'example.com'\nos.system('ping ' + host)\n",
        "expect_secrets": False,
        "expect_vulns": {"COMMAND_INJECTION"},
    },
    {
        "name": "command_fstring_vuln",
        "code": "import subprocess\nhost='1.1.1.1'\nsubprocess.run(f'ping {host}')\n",
        "expect_secrets": False,
        "expect_vulns": {"COMMAND_INJECTION"},
    },
    {
        "name": "command_safe_args",
        "code": "import subprocess\nsubprocess.run(['ping', host])\n",
        "expect_secrets": False,
        "expect_vulns": set(),
    },
    {
        "name": "non_string_input",
        "code": {"not": "a string"},
        "expect_secrets": False,
        "expect_vulns": set(),
        "expect_error": True,
    },
    {
        "name": "safe_pattern",
        "code": "import os\napi_key = os.environ.get('API_KEY')\n",
        "expect_secrets": False,
        "expect_vulns": set(),
    },
    {
        "name": "safe_pattern_env",
        "code": "import os\napi_key = os.environ.get('API_KEY')\n",
        "expect_secrets": False,
        "expect_vulns": set(),
    },
]


def gather_types(results: dict) -> Set[str]:
    return {v["type"] for v in results.get("vulnerabilities", [])}


def gather_secrets(results: dict) -> List[dict]:
    return results.get("secrets", [])


@pytest.mark.parametrize("tcase", TEST_CASES)
def test_cases_detect(tcase):
    data = tcase["code"]
    res = analyze_code(data)

    # optional expected error
    if tcase.get("expect_error"):
        assert res.get("error") is not None

    actual_vulns = gather_types(res)

    if tcase.get("expect_vulns"):
        for e in tcase["expect_vulns"]:
            assert e in actual_vulns, f"Expected {e} in {actual_vulns} for {tcase['name']}"
    else:
        # no vulnerabilities expected
        assert actual_vulns == set() or len(actual_vulns) == 0

    # secrets expectation
    secrets = gather_secrets(res)
    if tcase["expect_secrets"]:
        assert len(secrets) >= 1, f"Expected secrets for {tcase['name']}"
    else:
        assert len(secrets) == 0


# computing evaluation metrics
def _evaluate_cases():
    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_expected = 0
    for t in TEST_CASES:
        res = analyze_code(t["code"]) if not isinstance(t["code"], dict) else analyze_code(t["code"])
        actual = gather_types(res)
        expected = t.get("expect_vulns", set())
        total_expected += len(expected)
        true_positives = len(actual & expected)
        false_positives = len(actual - expected)
        false_negatives = len(expected - actual)
        total_tp += true_positives
        total_fp += false_positives
        total_fn += false_negatives

    precision = total_tp / (total_tp + total_fp) if total_tp + total_fp > 0 else 0.0
    recall = total_tp / (total_tp + total_fn) if total_tp + total_fn > 0 else 0.0
    coverage = total_expected / len(TEST_CASES)
    return {
        "precision": precision,
        "recall": recall,
        "coverage": coverage,
        "cases": len(TEST_CASES),
        "total_tp": total_tp,
        "total_fp": total_fp,
        "total_fn": total_fn,
    }


def test_metrics_print():
    metrics = _evaluate_cases()
    # ensure metrics are computed and are floats
    assert isinstance(metrics["precision"], float)
    assert isinstance(metrics["recall"], float)
    assert metrics["cases"] == len(TEST_CASES)

    # print metrics to allow human inspection in CI logs
    print("Evaluation metrics:", metrics)


# Additional regression checks
def test_no_false_positive_on_safe_sql():
    safe_sql = "cursor.execute('SELECT * FROM t WHERE id=%s', (id,))"
    res = analyze_code(safe_sql)
    types = gather_types(res)
    assert "SQL_INJECTION" not in types


def test_detects_jwt_in_literal():
    code = "token = 'eyJhbGciOiJIUzI1NiJ9.payload.signature'"
    res = analyze_code(code)
    assert any(s.get("type") == "API_KEY" for s in res.get("secrets", []))


def test_env_secrets_not_detected_directly():
    # Using environment variables is the recommended method; analyzer shouldn't flag env reads
    code = "import os\napi_key = os.environ.get('API_KEY')\n"
    res = analyze_code(code)
    # No hard-coded secret values found
    assert len(res.get("secrets", [])) == 0


def test_safe_subprocess_no_shell():
    code = "import subprocess\nsubprocess.run(['ls', '-l', some_path])\n"
    res = analyze_code(code)
    assert not any(v.get("type") == "COMMAND_INJECTION" for v in res.get("vulnerabilities", []))


def test_mask_value_masks_long_tokens():
    s = "A"*40
    masked = mask_value(s, keep=4)
    assert '...' in masked
    # Mask should not contain the full original
    assert masked != s


def test_mask_value_short_strings():
    s = "abcd"
    masked = mask_value(s, keep=2)
    assert masked == "****"

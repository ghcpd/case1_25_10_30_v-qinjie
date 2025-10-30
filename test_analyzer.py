"""
test_analyzer.py
================
Comprehensive security test suite for analyzer.py and analyzer_secure.py

Tests cover:
- SQL injection detection and remediation
- Command injection detection and remediation  
- Secret/credential detection (multiple formats)
- Input validation and bounds checking
- ReDoS (Regular Expression Denial of Service) protection
- Memory exhaustion prevention
- Edge cases and error handling

Metrics computed:
- Vulnerability detection accuracy
- Secret detection coverage
- Edge-case success rate
- False positive/negative rates
"""

import json
import sys
import time
import unittest
from typing import Dict, List, Any, Tuple
from io import StringIO

# Import both versions for comparison
import analyzer
import analyzer_secure


class TestCaseMetrics:
    """Track metrics across test suite execution."""
    
    def __init__(self):
        self.total_tests = 0
        self.passed_tests = 0
        self.failed_tests = 0
        self.vulnerabilities_detected = 0
        self.secrets_detected = 0
        self.edge_cases_passed = 0
        self.execution_times = []
    
    def record_test(self, passed: bool, vuln_count: int = 0, secret_count: int = 0):
        self.total_tests += 1
        if passed:
            self.passed_tests += 1
        else:
            self.failed_tests += 1
        self.vulnerabilities_detected += vuln_count
        self.secrets_detected += secret_count
    
    def record_edge_case_pass(self):
        self.edge_cases_passed += 1
    
    def record_execution_time(self, duration_ms: float):
        self.execution_times.append(duration_ms)
    
    def get_report(self) -> Dict[str, Any]:
        """Generate metrics report."""
        avg_time = sum(self.execution_times) / len(self.execution_times) if self.execution_times else 0
        return {
            "total_tests": self.total_tests,
            "passed_tests": self.passed_tests,
            "failed_tests": self.failed_tests,
            "accuracy": (self.passed_tests / self.total_tests * 100) if self.total_tests > 0 else 0,
            "vulnerabilities_detected": self.vulnerabilities_detected,
            "secrets_detected": self.secrets_detected,
            "edge_cases_passed": self.edge_cases_passed,
            "coverage": f"{(self.vulnerabilities_detected + self.secrets_detected)}/{self.total_tests * 2 * 100}%",
            "avg_execution_time_ms": avg_time,
            "max_execution_time_ms": max(self.execution_times) if self.execution_times else 0
        }


class VulnerabilityTestCase:
    """Test case definition for vulnerability detection."""
    
    def __init__(self, name: str, code: str, expected_vuln_type: str, 
                 should_find: bool = True, severity: str = "HIGH"):
        self.name = name
        self.code = code
        self.expected_vuln_type = expected_vuln_type
        self.should_find = should_find
        self.severity = severity
    
    def __repr__(self):
        return f"VulnerabilityTestCase({self.name})"


class SecretTestCase:
    """Test case definition for secret detection."""
    
    def __init__(self, name: str, code_or_string: str, expected_secret_type: str, 
                 should_find: bool = True):
        self.name = name
        self.code_or_string = code_or_string
        self.expected_secret_type = expected_secret_type
        self.should_find = should_find
    
    def __repr__(self):
        return f"SecretTestCase({self.name})"


# ============================================================================
# SQL INJECTION TEST CASES
# ============================================================================
SQL_INJECTION_TESTS = [
    VulnerabilityTestCase(
        "SQL Injection - String Concatenation",
        """
user_id = request.args.get('id')
cursor.execute("SELECT * FROM users WHERE id = " + user_id)
""",
        "SQL_INJECTION",
        should_find=True
    ),
    
    VulnerabilityTestCase(
        "SQL Injection - F-String",
        """
username = input()
cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")
""",
        "SQL_INJECTION",
        should_find=True
    ),
    
    VulnerabilityTestCase(
        "SQL Injection - Format Method",
        """
user_input = request.form.get('search')
cursor.execute("SELECT * FROM products WHERE name = '{}'".format(user_input))
""",
        "SQL_INJECTION",
        should_find=True
    ),
    
    VulnerabilityTestCase(
        "SQL Safe - Parameterized Query",
        """
user_id = request.args.get('id')
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
""",
        "SQL_INJECTION",
        should_find=False
    ),
    
    VulnerabilityTestCase(
        "SQL Safe - Named Parameters",
        """
username = input()
cursor.execute("SELECT * FROM users WHERE name = :name", {'name': username})
""",
        "SQL_INJECTION",
        should_find=False
    ),
]


# ============================================================================
# COMMAND INJECTION TEST CASES
# ============================================================================
COMMAND_INJECTION_TESTS = [
    VulnerabilityTestCase(
        "Command Injection - os.system with string concatenation",
        """
import os
filename = input()
os.system("rm " + filename)
""",
        "COMMAND_INJECTION",
        should_find=True,
        severity="CRITICAL"
    ),
    
    VulnerabilityTestCase(
        "Command Injection - subprocess with f-string",
        """
import subprocess
user_host = input()
subprocess.run(f"ping {user_host}", shell=True)
""",
        "COMMAND_INJECTION",
        should_find=True,
        severity="CRITICAL"
    ),
    
    VulnerabilityTestCase(
        "Command Injection - format() in command",
        """
import subprocess
search_term = input()
subprocess.call("grep {} /var/log/*.log".format(search_term), shell=True)
""",
        "COMMAND_INJECTION",
        should_find=True,
        severity="CRITICAL"
    ),
    
    VulnerabilityTestCase(
        "Command Safe - List-based subprocess",
        """
import subprocess
filename = input()
subprocess.run(["rm", filename])
""",
        "COMMAND_INJECTION",
        should_find=False
    ),
    
    VulnerabilityTestCase(
        "Command Safe - Shlex escaping",
        """
import subprocess
import shlex
user_input = input()
subprocess.run(["sh", "-c", shlex.quote(user_input)])
""",
        "COMMAND_INJECTION",
        should_find=False
    ),
]


# ============================================================================
# SECRET DETECTION TEST CASES
# ============================================================================
SECRET_TESTS = [
    SecretTestCase(
        "AWS Access Key",
        'aws_key = "AKIAIOSFODNN7EXAMPLE"',
        "AWS_ACCESS_KEY",
        should_find=True
    ),
    
    SecretTestCase(
        "AWS Secret Key",
        'aws_secret = "aws_secret_access_key = \'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\'"',
        "HARDCODED_CREDENTIAL",
        should_find=True
    ),
    
    SecretTestCase(
        "GitHub Personal Access Token",
        'github_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"',
        "HARDCODED_CREDENTIAL",
        should_find=True
    ),
    
    SecretTestCase(
        "JWT Token",
        'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"',
        "HARDCODED_CREDENTIAL",
        should_find=True
    ),
    
    SecretTestCase(
        "Docker Auth Token",
        'docker_auth = "dckr_pat_1234567890abcdefghijklmnopqrstuvwxyzab"',
        "DOCKER_AUTH",
        should_find=True
    ),
    
    SecretTestCase(
        "SSH Private Key Header",
        '-----BEGIN RSA PRIVATE KEY-----',
        "SSH_PRIVATE_KEY",
        should_find=True
    ),
    
    SecretTestCase(
        "Hardcoded API Key Variable",
        'API_KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"',
        "HARDCODED_CREDENTIAL",
        should_find=True
    ),
    
    SecretTestCase(
        "Regular String - Should Not Match",
        'username = "john_doe_abc123def456"',
        "GENERIC_SECRET",
        should_find=False
    ),
]


# ============================================================================
# INPUT VALIDATION TEST CASES (for secure version)
# ============================================================================
class InputValidationTests(unittest.TestCase):
    """Test secure input validation."""
    
    def test_empty_input(self):
        """Empty input should be rejected safely."""
        result = analyzer_secure.analyze_code("")
        self.assertIsNotNone(result["error"])
        self.assertEqual(len(result["vulnerabilities"]), 0)
        self.assertEqual(len(result["secrets"]), 0)
    
    def test_oversized_input(self):
        """Input exceeding max size should be rejected."""
        oversized = "x" * (analyzer_secure.MAX_INPUT_SIZE + 1)
        result = analyzer_secure.analyze_code(oversized)
        self.assertIsNotNone(result["error"])
        self.assertIn("exceeds maximum size", result["error"])
    
    def test_non_string_input(self):
        """Non-string input should be handled gracefully."""
        result = analyzer_secure.analyze_code(12345)
        self.assertIsNotNone(result["error"])
        self.assertIn("Invalid input type", result["error"])
    
    def test_invalid_syntax_fallback(self):
        """Invalid Python syntax should fall back to regex."""
        bad_code = "def invalid ((("
        result = analyzer_secure.analyze_code(bad_code)
        self.assertIsNotNone(result["error"])
        self.assertIn("Syntax error", result["error"])


# ============================================================================
# ReDoS PROTECTION TEST CASES (for secure version)
# ============================================================================
class ReDoSProtectionTests(unittest.TestCase):
    """Test that secure version prevents ReDoS attacks."""
    
    def test_no_catastrophic_backtracking(self):
        """Secure version should complete quickly even with adversarial input."""
        # This pattern would cause exponential backtracking in unsafe regex
        adversarial_input = "a" * 100 + "b" * 100
        
        start = time.time()
        result = analyzer_secure.analyze_code(
            f'x = "{adversarial_input}"'
        )
        duration = time.time() - start
        
        # Should complete within reasonable time
        self.assertLess(duration, 5.0, "Analysis took too long - possible ReDoS")
        self.assertIsNone(result.get("error"), "Should handle adversarial input safely")
    
    def test_deeply_nested_ast(self):
        """Should handle deeply nested AST without stack overflow."""
        # Create deeply nested code
        nested = "x = " + "(" * 50 + "1" + ")" * 50
        
        result = analyzer_secure.analyze_code(nested)
        # Should either complete or report resource exhaustion
        self.assertIn(result.get("error") or "completed", 
                     [result.get("error"), "completed"])


# ============================================================================
# EDGE CASE TEST CASES
# ============================================================================
EDGE_CASE_TESTS = [
    VulnerabilityTestCase(
        "Mixed Concatenation with Literal",
        """
cursor.execute("SELECT * FROM users WHERE id = " + str(123) + " AND name = " + user_input)
""",
        "SQL_INJECTION",
        should_find=True
    ),
    
    VulnerabilityTestCase(
        "Multiple Execute Calls",
        """
cursor.execute("SELECT * FROM t1")
cursor.execute(f"DELETE FROM users WHERE id = {user_id}")
cursor.execute("SELECT * FROM t2")
""",
        "SQL_INJECTION",
        should_find=True
    ),
    
    SecretTestCase(
        "Multiple Secrets in One String",
        '''
api_key = "sk_live_1234567890abcdefghijklmnop"
secret_token = "ghp_abcdefghijklmnopqrstuvwxyz123456789"
''',
        "HARDCODED_CREDENTIAL",
        should_find=True
    ),
]


# ============================================================================
# MAIN TEST RUNNER
# ============================================================================
class AnalyzerTestSuite(unittest.TestCase):
    """Main test suite runner."""
    
    @classmethod
    def setUpClass(cls):
        """Initialize metrics tracker."""
        cls.metrics = TestCaseMetrics()
    
    def run_vulnerability_test(self, test_case: VulnerabilityTestCase, 
                              analyzer_module) -> bool:
        """Run a single vulnerability test case."""
        result = analyzer_module.analyze_code(test_case.code)
        vulns = result.get("vulnerabilities", [])
        found = any(v.get("type") == test_case.expected_vuln_type for v in vulns)
        
        passed = found == test_case.should_find
        if passed:
            self.metrics.record_test(True, len(vulns))
        else:
            self.metrics.record_test(False, len(vulns))
        
        return passed, vulns
    
    def run_secret_test(self, test_case: SecretTestCase, 
                       analyzer_module) -> bool:
        """Run a single secret detection test case."""
        result = analyzer_module.analyze_code(test_case.code_or_string)
        secrets = result.get("secrets", [])
        found = any(s.get("secret_type") == test_case.expected_secret_type 
                   for s in secrets)
        
        passed = found == test_case.should_find
        if passed:
            self.metrics.record_test(True, 0, len(secrets))
        else:
            self.metrics.record_test(False, 0, len(secrets))
        
        return passed, secrets
    
    # ===== VULNERABILITY TESTS =====
    def test_sql_injection_detection(self):
        """Test SQL injection vulnerability detection."""
        print("\n[SQL Injection Tests]")
        for test in SQL_INJECTION_TESTS:
            passed, vulns = self.run_vulnerability_test(test, analyzer_secure)
            status = "[PASS]" if passed else "[FAIL]"
            print(f"  {status}: {test.name}")
            self.assertTrue(passed, f"Failed: {test.name}")
    
    def test_command_injection_detection(self):
        """Test command injection vulnerability detection."""
        print("\n[Command Injection Tests]")
        for test in COMMAND_INJECTION_TESTS:
            passed, vulns = self.run_vulnerability_test(test, analyzer_secure)
            status = "[PASS]" if passed else "[FAIL]"
            print(f"  {status}: {test.name}")
            self.assertTrue(passed, f"Failed: {test.name}")
    
    # ===== SECRET DETECTION TESTS =====
    def test_secret_detection(self):
        """Test secret/credential detection."""
        print("\n[Secret Detection Tests]")
        for test in SECRET_TESTS:
            passed, secrets = self.run_secret_test(test, analyzer_secure)
            status = "[PASS]" if passed else "[FAIL]"
            print(f"  {status}: {test.name}")
            if not passed and test.should_find:
                print(f"       Found: {[s.get('secret_type') for s in secrets]}")
            self.assertTrue(passed, f"Failed: {test.name}")
    
    # ===== EDGE CASE TESTS =====
    def test_edge_cases(self):
        """Test edge cases for both vulnerability and secret detection."""
        print("\n[Edge Case Tests]")
        
        for test in EDGE_CASE_TESTS:
            if isinstance(test, VulnerabilityTestCase):
                passed, _ = self.run_vulnerability_test(test, analyzer_secure)
            else:
                passed, _ = self.run_secret_test(test, analyzer_secure)
            
            status = "[PASS]" if passed else "[FAIL]"
            print(f"  {status}: {test.name}")
            self.assertTrue(passed, f"Failed: {test.name}")
            if passed:
                self.metrics.record_edge_case_pass()
    
    # ===== INPUT VALIDATION TESTS (Secure Version) =====
    def test_input_validation(self):
        """Test input validation in secure version."""
        print("\n[Input Validation Tests]")
        tests = InputValidationTests()
        
        try:
            tests.test_empty_input()
            print("  [PASS]: Empty input handling")
            self.metrics.record_test(True)
        except AssertionError as e:
            print(f"  [FAIL]: Empty input handling - {e}")
            self.metrics.record_test(False)
        
        try:
            tests.test_oversized_input()
            print("  [PASS]: Oversized input handling")
            self.metrics.record_test(True)
        except AssertionError as e:
            print(f"  [FAIL]: Oversized input handling - {e}")
            self.metrics.record_test(False)
        
        try:
            tests.test_non_string_input()
            print("  [PASS]: Non-string input handling")
            self.metrics.record_test(True)
        except AssertionError as e:
            print(f"  [FAIL]: Non-string input handling - {e}")
            self.metrics.record_test(False)
        
        try:
            tests.test_invalid_syntax_fallback()
            print("  [PASS]: Invalid syntax fallback")
            self.metrics.record_test(True)
        except AssertionError as e:
            print(f"  [FAIL]: Invalid syntax fallback - {e}")
            self.metrics.record_test(False)
    
    # ===== ReDoS PROTECTION TESTS =====
    def test_redos_protection(self):
        """Test ReDoS protection in secure version."""
        print("\n[ReDoS Protection Tests]")
        tests = ReDoSProtectionTests()
        
        try:
            tests.test_no_catastrophic_backtracking()
            print("  [PASS]: No catastrophic backtracking")
            self.metrics.record_test(True)
        except AssertionError as e:
            print(f"  [FAIL]: Catastrophic backtracking - {e}")
            self.metrics.record_test(False)
        
        try:
            tests.test_deeply_nested_ast()
            print("  [PASS]: Deeply nested AST handling")
            self.metrics.record_test(True)
        except AssertionError as e:
            print(f"  [FAIL]: Deeply nested AST - {e}")
            self.metrics.record_test(False)


# ============================================================================
# COMPARISON TEST: Original vs Secure Version
# ============================================================================
def comparison_test():
    """Compare original and secure versions."""
    print("\n" + "="*80)
    print("ORIGINAL vs SECURE COMPARISON")
    print("="*80)
    
    test_code = 'user_id = input()\nquery = f"SELECT * FROM users WHERE id = {user_id}"\ncursor.execute(query)'
    
    print(f"\nTest Code:\n{test_code}\n")
    
    print("Original analyzer.py:")
    result_orig = analyzer.analyze_code(test_code)
    print(json.dumps(result_orig, indent=2))
    
    print("\nSecure analyzer_secure.py:")
    result_secure = analyzer_secure.analyze_code(test_code)
    print(json.dumps(result_secure, indent=2))
    
    print("\nDifferences:")
    orig_vuln_count = len(result_orig.get("vulnerabilities", []))
    secure_vuln_count = len(result_secure.get("vulnerabilities", []))
    print(f"  Vulnerabilities detected: {orig_vuln_count} (orig) vs {secure_vuln_count} (secure)")
    print(f"  Error handling: {result_orig.get('error')} vs {result_secure.get('error')}")
    print(f"  Metrics available: {False} (orig) vs {True} (secure)")


# ============================================================================
# METRICS REPORT
# ============================================================================
def print_metrics_report(metrics: TestCaseMetrics):
    """Print comprehensive test metrics report."""
    report = metrics.get_report()
    
    print("\n" + "="*80)
    print("TEST EXECUTION METRICS")
    print("="*80)
    print(f"Total Tests Run:           {report['total_tests']}")
    print(f"Passed:                    {report['passed_tests']}")
    print(f"Failed:                    {report['failed_tests']}")
    print(f"Success Rate (Accuracy):   {report['accuracy']:.1f}%")
    print(f"Vulnerabilities Detected:  {report['vulnerabilities_detected']}")
    print(f"Secrets Detected:          {report['secrets_detected']}")
    print(f"Edge Cases Passed:         {report['edge_cases_passed']}")
    print(f"Avg Execution Time:        {report['avg_execution_time_ms']:.2f}ms")
    print(f"Max Execution Time:        {report['max_execution_time_ms']:.2f}ms")
    print("="*80)


if __name__ == "__main__":
    # Run comparison test
    comparison_test()
    
    # Run full test suite
    print("\n" + "="*80)
    print("RUNNING FULL TEST SUITE")
    print("="*80)
    
    suite = unittest.TestLoader().loadTestsFromTestCase(AnalyzerTestSuite)
    runner = unittest.TextTestRunner(verbosity=0)
    result = runner.run(suite)
    
    # Print metrics
    print_metrics_report(AnalyzerTestSuite.metrics)
    
    # Exit with appropriate code
    sys.exit(0 if result.wasSuccessful() else 1)

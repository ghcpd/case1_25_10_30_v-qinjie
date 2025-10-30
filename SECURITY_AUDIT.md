Security Audit Report - analyzer.py

Summary of findings:
- The analyzer correctly detects several patterns such as AWS keys, long tokens, JWT-like strings, SQL injection via string concatenation, and command injection when commands are built via concatenation or f-strings.
- Potential issues:
  - Masking length: `mask_value` previously used a default `keep=6`, which might reveal too many characters of a secret. Reduced to `MASK_KEEP=4` to limit exposure.
  - Attribute name extraction could produce non-robust func names for dotted references; added `get_full_attr_name` to produce dotted name chains and improve detection consistency.
  - Command injection detection would flag `subprocess.run` calls even when the first argument is an argv-style list (safe); updated detection to skip list/tuple args.
  - Regex for generic long tokens (32+ alnum) is permissive and may lead to false positives. Consider adding context checks (variable names, assignment contexts, or use of known secret prefixes) to reduce false positives.
  - The analyzer previously scanned the entire string passed to `find_secrets_in_string`, which could be extremely long. Added `MAX_STRING_SCAN_LEN` to limit scanning.
  - For assignments like `self.secret = '...'`, the analyzer previously didn't consider attribute targets. Now it checks ast.Attribute as well.

Remediation suggestions:
- Maintain a conservative masking policy. Keep few characters in each side (e.g., 4) and make it configurable.
- When possible, only report secret patterns if in an assignment to a likely secret variable name or if observed in a config file context. This reduces false positives.
- Add a configurable maximum scan length and slow-path handling for large inputs.
- Consider adding optional contextual checks (e.g., surrounding words, comments that label something as a key) to reduce false positives and prioritize high-confidence matches.
- Log only masked snippets and avoid including raw values in logs or debugging output.

Test coverage:
- Unit tests cover: AWS key detection, JWT detection, long token detection, name attribute detection, SQL injection via concatenation, not flagging parameterized SQL, command injection detection, ignoring safe `subprocess.run` list forms, handling non-string inputs, and fallback for parse errors.
- Created a custom runner `run_tests.py` to compute pass/fail and metrics.

Recommended next steps:
- Add detection for more SQL frameworks and libraries (e.g., asyncpg, SQLAlchemy text())
- Add detection for other secret types (e.g., OAuth client IDs, GCP service account keys)
- Harden regexes to reduce false positives and consider whitelisting likely safe tokens (UUIDs, test data)
- Add performance tests to ensure analyzer handles large files without resource exhaustion


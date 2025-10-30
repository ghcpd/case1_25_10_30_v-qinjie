Security analyzer for Python code strings (case1_25_10_30_v-qinjie)

This repository contains a small static analysis tool (`analyzer.py`) to detect potential secrets and simple vulnerabilities such as SQL injection and command injection patterns. The repository also includes test cases and a test runner.

Files:
- `analyzer.py`: Static analyzer implementation
- `tests/test_analyzer.py`: PyTest unit tests
- `run_tests.py`: Custom test harness that runs multiple sample cases and computes metrics
- `run_tests.sh` / `run_tests.ps1`: Platform-specific test runners
- `requirements.txt`: Required packages for the test environment
- `Dockerfile`: Containerized test execution

How to run tests locally:
- Linux/macOS:
  - ./setup.sh
  - source venv/bin/activate
  - ./run_tests.sh
- Windows (PowerShell):
  - python -m venv venv; .\venv\Scripts\Activate.ps1
  - pip install -r requirements.txt
  - .\run_tests.ps1

Security notes and remediation suggestions:
- Avoid exposing full secret values in logs or outputs. The analyzer masks strings, but the mask length can be adjusted via `MASK_KEEP` to minimize leak surface.
- For regex patterns, prefer context-aware detection instead of generic long alphanumeric matches to reduce false positives.
- When parsing unknown input, protect the analyzer from extremely large strings by clipping to a maximum scan length (`MAX_STRING_SCAN_LEN`).
- Build robust attribute/function name extraction to handle dotted expressions, and ignore safe argument forms (e.g., subprocess.run with argv list) when detecting command injection.


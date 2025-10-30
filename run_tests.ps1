# PowerShell runner for tests
$ErrorActionPreference = 'Stop'
python -m pytest -q --disable-warnings --maxfail=1
python run_tests.py

#!/usr/bin/env bash
# Run tests and coverage
set -e
PYTHON=${PYTHON:-python}
${PYTHON} -m pytest -q --disable-warnings --maxfail=1
# Run the custom runner for additional metrics
${PYTHON} run_tests.py

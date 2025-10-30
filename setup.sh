#!/usr/bin/env bash
set -euo pipefail

# Create virtual environment and install requirements
python -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# Run tests
python run_tests.py

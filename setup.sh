#!/usr/bin/env bash
set -euo pipefail

# Create a venv and install requirements
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

# Run tests
pytest -q

#!/usr/bin/env bash
# Simple setup script to create a virtualenv and install requirements (Unix/WSL/macOS). On Windows, run equivalent using PowerShell or use WSL.
python -m venv .venv
.venv/Scripts/pip install --upgrade pip
.venv/Scripts/pip install -r requirements.txt

echo "Setup complete. Activate the environment with: .venv\\Scripts\\Activate"
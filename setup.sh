#!/bin/bash
# setup.sh - Setup environment and run security tests

set -e  # Exit on error

echo "========================================"
echo "Security Test Environment Setup"
echo "========================================"

# Detect OS
if [[ "$OSTYPE" == "msys" || "$OSTYPE" == "win32" ]]; then
    IS_WINDOWS=true
else
    IS_WINDOWS=false
fi

# Python detection
if command -v python3 &> /dev/null; then
    PYTHON_CMD="python3"
elif command -v python &> /dev/null; then
    PYTHON_CMD="python"
else
    echo "ERROR: Python not found"
    exit 1
fi

echo "Python: $PYTHON_CMD ($($PYTHON_CMD --version))"

# Create virtual environment if not exists
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    $PYTHON_CMD -m venv venv
fi

# Activate virtual environment
if [ "$IS_WINDOWS" = true ]; then
    echo "Activating venv (Windows)..."
    source venv/Scripts/activate
else
    echo "Activating venv (Unix)..."
    source venv/bin/activate
fi

# Upgrade pip
echo "Upgrading pip..."
pip install --upgrade pip setuptools wheel

# Install dependencies
echo "Installing dependencies from requirements.txt..."
if [ -f "requirements.txt" ]; then
    pip install -r requirements.txt
else
    echo "WARNING: requirements.txt not found"
fi

# Run tests
echo ""
echo "========================================"
echo "Running Security Tests"
echo "========================================"
echo ""

$PYTHON_CMD test_analyzer.py

echo ""
echo "========================================"
echo "Test Execution Complete"
echo "========================================"

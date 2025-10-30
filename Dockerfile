FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy application files
COPY analyzer.py analyzer_secure.py test_analyzer.py requirements.txt ./

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Set environment for Python to run in unbuffered mode
ENV PYTHONUNBUFFERED=1

# Default command runs the tests
CMD ["python3", "test_analyzer.py"]

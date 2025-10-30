FROM python:3.11-slim
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir -r requirements.txt
CMD ["bash", "-lc", "python -m pytest -q --disable-warnings --maxfail=1 && python run_tests.py"]

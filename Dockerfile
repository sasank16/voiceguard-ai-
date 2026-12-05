# Production-style single container for fast reproducible sample evaluation & API execution
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src:/app

WORKDIR /app

# Install pinned Python dependencies (exclude Windows/optional heavy packages only if needed;
# standard Linux wheels are available for Python 3.12)
COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml ./
COPY policies ./policies
COPY src ./src
COPY datasets ./datasets
COPY evaluation ./evaluation
COPY tests ./tests
COPY README.md SUBMISSION.md ./

EXPOSE 8000

# Default command runs the self-contained <3-minute end-to-end sample evaluation
CMD ["python", "evaluation/run_sample.py"]

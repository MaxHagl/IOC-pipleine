# ------------------------------
# IOC Triage Pipeline Dockerfile
# ------------------------------

# 1. Base image
FROM python:3.11-slim

# 2. Set working directory
WORKDIR /app

# 3. Copy project files
COPY . /app

# 4. Install system dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    libssl-dev \
    libffi-dev \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# 5. Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# 6. Default command
CMD ["python", "scripts/ioc_triage.py", "--input", "data/samples/raw.ndjson", "--hours", "72", "-v"]

FROM python:3.11-slim

# libmagic1: required by python-magic, a pycti dependency.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py config.yml ./
CMD ["python", "main.py"]

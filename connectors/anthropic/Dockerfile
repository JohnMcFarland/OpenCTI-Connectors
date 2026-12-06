# Anthropic publications connector (CONNECTOR-ANTHROPIC-V1).
#
# Self-contained build (context = this folder). Not copied in: the shared
# microservices/ package (pdf-renderer client, classifier, freshness
# gate), volume-mounted read-only at /microservices, the parent of /app,
# where main.py looks for it. Required.
# PDF rendering is delegated to the pdf-renderer service, so there are no
# Playwright or WeasyPrint dependencies.
FROM python:3.11-slim-bookworm

# libmagic1: required by python-magic, a pycti dependency. Installed before pip.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ ./
CMD ["python", "main.py"]

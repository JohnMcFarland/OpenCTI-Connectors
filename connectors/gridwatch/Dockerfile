# Gridwatch connector: official statistics on crime connected to migration.
#
# No browser in this image: sources are read with a plain HTTP client, the PDF
# is either the publisher's own PDF or made by the shared pdf-renderer
# service. The shared microservices/ package (pdf-renderer client, report-type
# classifier, freshness gate, connector kit) is volume-mounted read-only at
# /microservices, the parent of /app, where main.py looks for it. Required.
# sources.yml is copied as a default and normally mounted read-only over it,
# so a profile change is an edit and a restart, never a rebuild.
FROM python:3.11-slim

# libmagic1: required by python-magic, a pycti dependency. Installed before pip.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py sources.py config.yml sources.yml ./
CMD ["python", "main.py"]

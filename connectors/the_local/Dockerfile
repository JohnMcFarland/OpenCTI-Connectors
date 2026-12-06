# The Local connector.
#
# No browser and no PDF library in this image: the tag RSS feeds list the articles, each article page is read with a plain HTTP client, and the PDF is made by the shared pdf-renderer service. The shared
# microservices/ package (pdf-renderer client, report-type classifier,
# freshness gate) is volume-mounted read-only at /microservices, the parent of
# /app, where main.py looks for it. Required.
FROM python:3.11-slim

# libmagic1: required by python-magic, a pycti dependency. Installed before pip.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py config.yml ./
CMD ["python", "main.py"]

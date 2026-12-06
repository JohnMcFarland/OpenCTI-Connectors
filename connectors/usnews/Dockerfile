# U.S. News & World Report connector.
#
# Playwright base image: ships a version-matched Chromium plus its system
# dependencies. The browser is used ONLY to read the RSS feeds, because the
# origin's CDN blocks plain HTTP clients; the PDF is made by the shared
# pdf-renderer service. Keep the pip playwright version equal to the image tag.
# The shared microservices/ package (pdf-renderer client, report-type
# classifier, freshness gate) is volume-mounted read-only at /microservices,
# the parent of /app, where main.py looks for it. Required.
FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy

# libmagic1: required by python-magic, a pycti dependency. Installed before pip.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Browsers are present in the base image; this makes sure Chromium matches.
RUN playwright install chromium

COPY main.py config.yml ./
CMD ["python", "main.py"]

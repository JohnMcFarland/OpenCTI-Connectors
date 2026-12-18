FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /opt/connector

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates libmagic1 \
  && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /opt/connector/requirements.txt
RUN pip install --no-cache-dir -r /opt/connector/requirements.txt

COPY config.yml /opt/connector/config.yml
COPY src/ /opt/connector/src/

# State file folder (NSA_STATE_PATH); mount a volume here to keep it.
RUN mkdir -p /opt/connector/state

# The shared microservices/ package is volume-mounted read-only at
# /opt/microservices, two levels above src/, where opencti_publish.py looks
# for it. Required.

ENV PYTHONPATH="/opt/connector/src"

CMD ["python", "-u", "/opt/connector/src/connector.py"]

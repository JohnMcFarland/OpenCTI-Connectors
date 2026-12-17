FROM python:3.11-slim
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

RUN apt-get update && \
    apt-get install -y --no-install-recommends libmagic1 && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt /opt/opencti-connector-cve/requirements.txt
RUN pip3 install --no-cache-dir -r /opt/opencti-connector-cve/requirements.txt

COPY src /opt/opencti-connector-cve

COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

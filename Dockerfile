FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/netwatch
COPY . .
RUN pip install --no-cache-dir .

VOLUME ["/opt/netwatch/data"]

ENTRYPOINT ["netwatch"]
CMD ["--help"]

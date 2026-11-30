FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY start_wfc_server.py wfc_dns_server.py wfc_http_proxy.py test_wfc_e2e.py ./
COPY dwc_server ./dwc_server

ENV PYTHONUNBUFFERED=1 \
    WFC_DATA_DIR=/data \
    WFC_LOG_DIR=/data/logs \
    WFC_DWC_LOG_DIR=/data/logs/dwc \
    WFC_BIND_IP=0.0.0.0

VOLUME ["/data"]

EXPOSE 53/udp 80/tcp 27900/udp 27901/udp 28910/tcp 29900/tcp 29901/tcp 29920/tcp

ENTRYPOINT ["python", "-u", "/app/start_wfc_server.py"]

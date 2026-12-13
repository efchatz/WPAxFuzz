FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    aircrack-ng arp-scan iproute2 iputils-ping iw libpcap0.8 net-tools sudo tshark wireless-tools \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

WORKDIR /app
COPY . .
RUN mkdir -p /app/Logs

CMD ["python3", "fuzz.py"]

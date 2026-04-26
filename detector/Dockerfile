# Base image — slim Python to keep the container small
FROM python:3.11-slim

# Install iptables — needed by blocker.py to add/remove firewall rules
# The detector container needs to run with --cap-add=NET_ADMIN
# so it has permission to modify iptables rules
RUN apt-get update && \
    apt-get install -y --no-install-recommends iptables && \
    rm -rf /var/lib/apt/lists/*

# Create the audit log directory
# blocker.py also creates it defensively, but doing it here
# ensures it exists before the process even starts
RUN mkdir -p /var/log/ddos-detector

# Set working directory — all our Python files live here
WORKDIR /app

# Copy requirements first — Docker caches this layer
# If requirements.txt hasn't changed, pip install is skipped on rebuild
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy all detector Python files and config
COPY . .

# The daemon runs as main.py — starts all threads and blocks on monitor
CMD ["python", "main.py"]

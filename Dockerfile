# Stage 1: Build the React Frontend (Debian 12 / bookworm — same base family as runtime)
FROM node:20-bookworm-slim AS frontend-builder
WORKDIR /app/frontend

COPY frontend/package*.json ./
# ci, not install: exact package-lock versions, same as the test build.
RUN npm ci

COPY frontend/ ./
RUN npm run build

# Stage 2: FastAPI Backend
FROM python:3.11-slim-bookworm

# System dependencies
# openvpn: for potential management interface tooling (OpenVPN runs on host)
# nftables + iptables: ACL enforcement on host kernel
RUN apt-get update && apt-get install -y --no-install-recommends \
    openvpn \
    nftables \
    iptables \
    openssl \
    procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN mkdir -p /app/backend/data /etc/openvpn/ccd

COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ /app/backend/

# Copy built frontend assets from Stage 1
COPY --from=frontend-builder /app/backend/static /app/backend/static

# Port 8001 (8000 is used by the WireGuard panel when both run on one host)
EXPOSE 8001

ENV PYTHONPATH=/app
# PYTHONUNBUFFERED so [Startup]/[Poller] prints flush to docker logs immediately.
ENV PYTHONUNBUFFERED=1
# Single worker is intentional — do NOT add --workers >1: the app runs one
# background traffic poller and keeps rate-limit/login state in-process memory.
# Multiple workers would duplicate the poller and split the rate-limit counters.
CMD ["uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8001"]

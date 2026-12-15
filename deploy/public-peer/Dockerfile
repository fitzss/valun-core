FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY valun_core ./valun_core
COPY enclave ./enclave

RUN pip install --no-cache-dir --no-deps . && mkdir -p /var/lib/valun

ENV PYTHONUNBUFFERED=1
ENV VALUN_DB_PATH=/var/lib/valun/valun_public_peer.db
ENV VALUN_ERGO_NODE_URL=http://213.239.193.208:9053
ENV VALUN_ERGO_MAINNET_PRIMARY=http://213.239.193.208:9053
ENV VALUN_ERGO_MAINNET_SECONDARY=http://159.65.11.55:9053
ENV VALUN_ERGO_MAINNET_EXPLORER=https://api.ergoplatform.com/api/v1
EXPOSE 8080

CMD ["sh", "-c", "exec python -m valun_core node start --name valun-public-house-1 --host 0.0.0.0 --port 8080 --public-url https://valun-peer.fly.dev --acceptance-house --db \"${VALUN_DB_PATH:-/var/lib/valun/valun_public_peer.db}\""]

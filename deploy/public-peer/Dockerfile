FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY valun_core ./valun_core

RUN pip install --no-cache-dir --no-deps .

ENV PYTHONUNBUFFERED=1
ENV VALUN_ERGO_NODE_URL=http://176.9.15.237:9052
EXPOSE 8080

CMD ["python", "-m", "valun_core", "node", "start", "--name", "valun-public-house-1", "--host", "0.0.0.0", "--port", "8080", "--public-url", "https://valun-peer.fly.dev", "--acceptance-house", "--db", "/tmp/valun_public_peer.db"]

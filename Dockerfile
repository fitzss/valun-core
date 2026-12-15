FROM python:3.12-slim

LABEL org.opencontainers.image.title="Valun Core MCP Server" \
      org.opencontainers.image.description="Zero-dollar default spend-cap wallet guard & verifiable credit for AI agents (6 closed-schema MCP tools, zero runtime dependencies)" \
      org.opencontainers.image.source="https://github.com/fitzss/valun-core" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VALUN_DB=/data/valun.sqlite3

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY valun_core ./valun_core
COPY enclave ./enclave

RUN pip install --no-cache-dir --no-deps . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin valun \
    && mkdir -p /data /home/valun/.valun \
    && chown -R valun:valun /data /home/valun/.valun

USER valun
VOLUME ["/data"]

ENTRYPOINT ["valun-core", "mcp"]

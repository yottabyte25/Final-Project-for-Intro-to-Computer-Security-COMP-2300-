# ADDED: SecureDrop client image. Every container built from it trusts the same
# test CA (copied from ./ca), so registration gets a certificate automatically.
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

WORKDIR /app

# The only dependency; the only step that needs internet (at build time).
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py secure_drop ./
COPY ca ./ca
# Safe even if the zip was extracted on Windows (lost execute bit, CRLF line endings)
RUN sed -i 's/\r$//' secure_drop && chmod +x secure_drop

ENV PYTHONUNBUFFERED=1

# Containers idle; each user runs ./secure_drop interactively via `docker compose exec`
CMD ["sleep", "infinity"]

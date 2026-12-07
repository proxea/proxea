# Production image for the proxea control plane — multi-arch (amd64/arm64).
# Built and published to ghcr.io by .github/workflows/docker-publish.yml.
#
# State lives in SQLite — mount a volume at /data and point PROXEA_DB there:
#   -e PROXEA_DB=/data/proxea.db -v proxea-control:/data
# PROXEA_ADMIN_TOKEN is mandatory (fail-closed — the control refuses to
# boot without secrets, same as the edge).
FROM python:3.12-slim
WORKDIR /app
COPY control/requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY control/main.py control/db.py control/egress.py ./
EXPOSE 8090
VOLUME ["/data"]
ENV PROXEA_DB=/data/proxea.db
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8090"]

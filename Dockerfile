# Multi-arch (linux/amd64, linux/arm64 for Apple Silicon): docker buildx build --platform linux/amd64,linux/arm64 .
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 pg
WORKDIR /app
COPY requirements/ requirements/
RUN pip install --no-cache-dir -r requirements/core.txt -r requirements/api.txt
COPY provenanceguard/ provenanceguard/
COPY migrations/ migrations/
COPY fixtures/ fixtures/
COPY evaluation/ evaluation/
USER pg
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "provenanceguard.api:app", "--host", "0.0.0.0", "--port", "8000"]

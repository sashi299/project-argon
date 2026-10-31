# ARGON sandbox image - one container per task. It contains NO Tor daemon: Tor runs in the separate
# `tor-proxy` service, and this container is attached ONLY to the internal (no-internet) network.
FROM mcr.microsoft.com/playwright/python:v1.48.0-noble

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY cdr_worker.py media_cdr.py url_guard.py ./

RUN useradd -m -u 1001 argonuser && chown -R argonuser:argonuser /app
USER argonuser
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Run read-only with:  --read-only --tmpfs /tmp --tmpfs /home/argonuser --cap-drop=ALL --network argon-internal
ENTRYPOINT ["python", "cdr_worker.py"]

FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m -u 1003 argonapi && chown -R argonapi /app
USER argonapi
EXPOSE 8000
# Production: set ARGON_ENV=production plus ARGON_JWT_SECRET, ARGON_AUDIT_KEY, ARGON_DATA_KEY, DATABASE_URL (see ../.env.example).
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

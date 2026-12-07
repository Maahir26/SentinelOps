# Untested optional container build. Publish port only to host loopback and supply
# SENTINEL_API_TOKEN at runtime. Container image downloads require network access.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
ENV SENTINEL_DB=/data/sentinel.db
RUN mkdir /data && chown 10001 /data
USER 10001
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]

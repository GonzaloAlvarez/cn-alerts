# cn-alerts triage relay — Python, non-root, holds the only SSH identity the
# agent can use (the `triage` key, read-only mount, restricted verbs on hosts).
FROM python:3.13-alpine
RUN apk add --no-cache openssh-client ca-certificates curl \
 && adduser -D -u 1000 -h /app triage
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
RUN mkdir -p /data && chown triage:triage /data
USER triage
EXPOSE 8090
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090", "--log-level", "info"]

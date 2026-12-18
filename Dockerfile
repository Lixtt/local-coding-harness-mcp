FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ripgrep bash openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY src /app/src

RUN mkdir -p /workspace
EXPOSE 8765

ENTRYPOINT ["python3", "/app/src/harness_server.py"]
CMD ["--workspace", "/workspace", "--transport", "http", "--host", "0.0.0.0", "--port", "8765"]

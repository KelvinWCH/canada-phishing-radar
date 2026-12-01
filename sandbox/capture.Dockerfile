# syntax=docker/dockerfile:1
FROM mcr.microsoft.com/playwright/python:v1.65.3-noble@sha256:480ed4660a817474a498c4d4f8cd58871a6d4354e57aa048d8ed53c3f2cc17f6

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/opt/capture-venv/bin:$PATH

COPY requirements.txt /tmp/requirements.txt
RUN /usr/bin/python3 -m venv --without-pip /opt/capture-venv \
    && /usr/bin/python3 -m pip --python /opt/capture-venv/bin/python install \
        --no-deps --only-binary=:all: --require-hashes --requirement /tmp/requirements.txt \
    && rm /tmp/requirements.txt

WORKDIR /app
COPY capture.py /app/capture.py
COPY captures /app/captures
COPY preflight /app/preflight

USER pwuser

ENTRYPOINT ["/opt/capture-venv/bin/python", "/app/capture.py"]
LABEL io.phishing-radar.image="capture"

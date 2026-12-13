# syntax=docker/dockerfile:1

FROM python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
COPY deploy/jetson/docker/clip-export/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --only-binary=:all: --index-url https://download.pytorch.org/whl/cpu \
        torch==2.15.0 torchvision==0.29.2 \
    && pip install --no-cache-dir --no-deps --only-binary=:all: --require-hashes \
        --requirement /tmp/requirements.txt \
    && pip check \
    && rm /tmp/requirements.txt
COPY deploy/jetson/scripts/export_clip_model.py /export_clip_model.py
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ORT_DISABLE_TELEMETRY=1 \
    HF_HUB_OFFLINE=1
USER 10001:10001
ENTRYPOINT ["python", "/export_clip_model.py"]

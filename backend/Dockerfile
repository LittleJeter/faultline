FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN useradd --create-home --uid 10001 faultline

COPY pyproject.toml ./
COPY app ./app
COPY detections ./detections

RUN pip install --no-cache-dir . && chown -R faultline:faultline /app

USER faultline

EXPOSE 8010

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8010"]

# VerifyFix Python Sandbox Image (Phase D — Split Runtime)
FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

RUN pip install --no-cache-dir \
    flask \
    fastapi \
    starlette \
    httpx \
    sqlalchemy \
    pydantic \
    requests \
    cryptography \
    pyjwt \
    jinja2 \
    pyyaml

COPY auto_mock.py /usr/local/lib/python3.11/site-packages/auto_mock.py

RUN useradd --create-home --shell /bin/sh sandbox
USER sandbox
WORKDIR /app

CMD ["python3"]

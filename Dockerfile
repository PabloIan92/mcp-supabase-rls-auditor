FROM python:3.12-bookworm-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY auditor ./auditor
COPY .actor ./.actor

RUN pip install --no-cache-dir --upgrade pip setuptools && pip install --no-cache-dir -e .

RUN mkdir -p /app/project /app/storage && chown -R 1000:1000 /app/project /app/storage

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
EXPOSE 3000

USER 1000

CMD ["python", "-m", "src.main"]
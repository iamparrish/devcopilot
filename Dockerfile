FROM python:3.12-slim

LABEL org.opencontainers.image.title="DevCopilot" \
      org.opencontainers.image.description="Hybrid static + Gemini AI engineering lifecycle assistant"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

RUN addgroup --system devcopilot && adduser --system --ingroup devcopilot devcopilot

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY LICENSE ./LICENSE

RUN chown -R devcopilot:devcopilot /app
USER devcopilot

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; port = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)"

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080}"]

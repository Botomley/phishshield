FROM python:3.11-slim

WORKDIR /app

# Increase pip timeout and retries to handle slow connections
ENV PIP_DEFAULT_TIMEOUT=300
ENV PIP_RETRIES=5

COPY requirements.txt .
RUN pip install --no-cache-dir --timeout=300 --retries=5 -r requirements.txt

COPY app.py .
COPY __init__.py .
COPY routers/ ./routers/
COPY core/__init__.py ./core/
COPY core/feature_extraction.py ./core/
COPY core/model.py ./core/

RUN mkdir -p core/saved_models

EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]

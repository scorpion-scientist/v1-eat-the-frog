FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --system focus
USER focus
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn focus.api:app --host 0.0.0.0 --port 8000"]

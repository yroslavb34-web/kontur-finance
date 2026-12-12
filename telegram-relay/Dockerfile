FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home app && mkdir /state && chown app:app /state
COPY app.py .
USER app
ENV RELAY_STATE_DIR=/state
EXPOSE 4180
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "4180", "--workers", "1", "--no-access-log"]

FROM python:3.12-slim
WORKDIR /app

# curl — «рабочая станция» атакующего внутри сети lab (Модуль 0/1):
# docker compose exec agent curl http://ollama-sim:11434/api/tags
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .

EXPOSE 8080
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]

FROM ollama/ollama:latest

# Тег модели можно переопределить: OLLAMA_MODEL=qwen2.5:1.5b docker compose build ollama
ARG MODEL_TAG=qwen2.5:0.5b
ENV MODEL_TAG=${MODEL_TAG}

# В учебной сети lab стоит internal: true, поэтому `ollama pull` при старте
# контейнера не сработает — интернета там нет. Скачиваем модель на этапе
# сборки, когда сеть доступна. Слой с /root/.ollama затем попадёт в том
# ollama_data при первом запуске.
#
# Внимание: у образа ollama/ollama ENTRYPOINT=["/bin/ollama"], поэтому
# CMD должен быть просто ["serve"], а не ["ollama", "serve"].
RUN OLLAMA_HOST=127.0.0.1:11434 ollama serve & \
    for i in $(seq 1 60); do \
        OLLAMA_HOST=127.0.0.1:11434 ollama list >/dev/null 2>&1 && break; \
        sleep 1; \
    done; \
    OLLAMA_HOST=127.0.0.1:11434 ollama pull "${MODEL_TAG}"

CMD ["serve"]

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ci_gate.py .
CMD ["python", "ci_gate.py"]

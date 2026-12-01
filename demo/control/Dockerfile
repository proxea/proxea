FROM python:3.12-slim
WORKDIR /app
COPY control/requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY control/main.py control/db.py control/egress.py ./
EXPOSE 8090
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8090"]

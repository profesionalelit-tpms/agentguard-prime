FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# CLI de Docker para el sandbox (Fase 4): el gateway crea un
# contenedor por llamada aprobada a través del socket montado en
# /var/run/docker.sock (ver docker-compose.yml). Solo hace falta el
# cliente: docker.io trae cliente y daemon, y el daemon no se usa
# dentro de este contenedor. Sin validar con Docker en el entorno
# de construcción (no hay Docker ahí).
RUN apt-get update \
    && apt-get install -y --no-install-recommends docker.io \
    && rm -rf /var/lib/apt/lists/*

# El gateway es un paquete: se copia entero y se arranca como
# `gateway.main:app`, igual que en local y en los tests.
COPY . ./gateway/

ENV AGENTGUARD_VERSION=0.1.0

EXPOSE 8000

CMD ["uvicorn", "gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]

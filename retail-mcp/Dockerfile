FROM python:3.12-slim

WORKDIR /app

COPY retail-mcp/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# El servicio importa el núcleo de dominio (retail/): el contexto de
# build es la raíz del repo (ver docker-compose.yml), así que se
# copia el paquete entero, no solo main.py.
COPY retail-mcp/main.py .
COPY retail-mcp/observability.py .
COPY retail/ ./retail/

ENV AGENTGUARD_VERSION=0.1.0

EXPOSE 8082

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8082"]

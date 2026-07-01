# Imagen oficial de Python slim para producción
FROM python:3.11-slim

# Directorio de trabajo dentro del contenedor
WORKDIR /app

# Copiar primero el archivo de requisitos para aprovechar el caché de Docker
COPY requirements.txt .

# Instalar dependencias del sistema sin caché para mantener la imagen ligera
RUN pip install --no-cache-dir -r requirements.txt

# Copiar el código fuente de la solución hexagonal
COPY . .

# Exponer el puerto por el que escuchará FastAPI
EXPOSE 8000

# Variables de entorno por defecto
ENV PYTHONPATH=/app

# Comando de arranque del servidor ASGI de producción Uvicorn
CMD ["uvicorn", "adapters.primary.http_api:app", "--host", "0.0.0.0", "--port", "8000"]

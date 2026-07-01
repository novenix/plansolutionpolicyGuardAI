# Eve Guard Policy Verifier (Pregunta 2)

Este directorio contiene la implementación del componente de verificación de políticas semánticas basado en LLM para **Eve Guard**. La solución está diseñada utilizando **Arquitectura Hexagonal (Puertos y Adaptadores)** y expuesta como un microservicio HTTP con **FastAPI**, empaquetada mediante **Dockerfile** para su fácil despliegue en la nube (AWS ECS / Fargate).

---

## 1. Estructura del Proyecto (Arquitectura Hexagonal)

El código se organiza desacoplando las reglas de negocio de la tecnología de entrada (FastAPI) y salida (Gemini / Mock):

```
plansolution/
├── domain/                  # NÚCLEO (Domain): Reglas de negocio puras
│   ├── models.py            # Modelos del dominio tipados (VerificationResult, Operation, Policy)
│   └── services.py          # Centraliza los Hard Checks (DLP, API Whitelists) y la orquestación del LLM
├── ports/                   # CONTRATOS (Ports): Interfaces de desacoplamiento
│   ├── llm_port.py          # Interfaz (Protocol) para comunicarse con el LLM
│   └── registry_port.py     # Interfaz para persistir políticas de origen
├── adapters/                # TECNOLOGÍA (Adapters): Implementaciones externas
│   ├── primary/             # Adaptadores de entrada (HTTP / FastAPI)
│   │   └── http_api.py      # Servidor FastAPI expuesto para recibir peticiones de Eve Guard
│   └── secondary/           # Adaptadores de salida (Driven)
│       ├── gemini_adapter.py # Llamada real a la API de Gemini (urllib)
│       ├── mock_adapter.py   # Simulador local para testing sin conexión
│       └── registry_adapter.py # Diccionario en memoria (RAM) para persistir políticas
├── requirements.txt         # fastapi, uvicorn, pydantic, pyyaml, pytest
└── Dockerfile               # Contenedor Docker para AWS
```

---

## 2. Preparación del Entorno

1. **Activar el entorno virtual**:
   ```bash
   source .venv/bin/activate
   ```

2. **Instalar dependencias**:
   ```bash
   pip install -r requirements.txt
   ```

---

## 3. Ejecución de Pruebas Unitarias

La suite de pruebas en `test_policy_verifier.py` evalúa los 10 escenarios (los 6 casos obligatorios del examen, el registro en memoria y las auditorías de seguridad).

Para correr los tests en local usando el mock determinista del LLM de forma instantánea:
```bash
pytest -v test_policy_verifier.py
```

---

## 4. Ejecución del Servidor Local (FastAPI)

Para levantar el microservicio de red localmente y escuchar peticiones HTTP en el puerto `8000`:

```bash
uvicorn adapters.primary.http_api:app --reload --port 8000
```

### Endpoints Disponibles:
* **`POST /verify`**: Recibe `{ "origin_id": "...", "policy_str": "...", "operation": {...} }` y devuelve el JSON estructurado con la decisión de seguridad.
* **`POST /policies`**: Guarda/registra una política asociada a un origen en caché RAM.
* **`GET /policies/{origin_id}`**: Recupera la política de la memoria.
* **`POST /policies/review`**: Analiza si un YAML de política es seguro (`SAFE`) o riesgoso (`RISKY`).

---

## 5. Integración con LLM Real (Gemini API)

Si configuras la variable de entorno `GEMINI_API_KEY`, el adaptador HTTP de FastAPI (`adapters/primary/http_api.py`) instanciará automáticamente el `GeminiLLMAdapter` en lugar del Mock, enviando prompts reales a la API de `gemini-2.5-flash` y validando las respuestas JSON dinámicamente con Pydantic.

```bash
export GEMINI_API_KEY="tu-api-key-de-gemini"
uvicorn adapters.primary.http_api:app --port 8000
```

---

## 6. Ejecución en Contenedor (Docker / Simulación AWS)

Para compilar y correr la aplicación en un contenedor aislado imitando un despliegue real en AWS ECS:

```bash
# Compilar la imagen
docker build -t eve-guard-verifier .

# Correr el contenedor mapeando el puerto 8000
docker run -p 8000:8000 --env GEMINI_API_KEY="tu-api-key" eve-guard-verifier
```

# Guard Policy Verifier (Question 2)

This directory contains the implementation of the LLM-based semantic policy verification component for a **Guard**. The solution is designed using **Hexagonal Architecture (Ports and Adapters)** and exposed as an HTTP microservice with **FastAPI**, packaged via a **Dockerfile** for easy cloud deployment (AWS ECS / Fargate).

---

## 1. Project Structure (Hexagonal Architecture)

The code is organized by decoupling business rules from the input (FastAPI) and output (Gemini / Mock) technology:

```
plansolution/
├── domain/                  # CORE (Domain): Pure business rules
│   ├── models.py            # Typed domain models (VerificationResult, Operation, Policy)
│   └── services.py          # Centralizes local Hard Checks (DLP, API Whitelists) and LLM orchestration
├── ports/                   # CONTRACTS (Ports): Decoupling interfaces
│   ├── llm_port.py          # Interface (Protocol) to communicate with the LLM
│   └── registry_port.py     # Interface to persist origin policies
├── adapters/                # TECHNOLOGY (Adapters): External implementations
│   ├── primary/             # Inbound Adapters (HTTP / FastAPI)
│   │   └── http_api.py      # FastAPI server exposed to receive verification requests
│   └── secondary/           # Outbound Adapters (Driven)
│       ├── gemini_adapter.py # Real calls to the Gemini API (urllib)
│       ├── mock_adapter.py   # Local simulator for offline testing
│       └── registry_adapter.py # In-memory (RAM) dictionary to persist policies
├── requirements.txt         # fastapi, uvicorn, pydantic, pyyaml, pytest
└── Dockerfile               # Docker container for AWS deployment
```

---

## 2. Environment Setup

1. **Activate the virtual environment**:
   ```bash
   source .venv/bin/activate
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## 3. Running Unit Tests

The test suite in `test_policy_verifier.py` evaluates all 10 scenarios (the 6 mandatory test cases, the in-memory registry, and policy safety audits).

To run the tests locally using the deterministic LLM mock instantly:
```bash
pytest -v test_policy_verifier.py
```

---

## 4. Running the Local Server (FastAPI)

To start the network microservice locally and listen for HTTP requests on port `8000`:

```bash
uvicorn adapters.primary.http_api:app --reload --port 8000
```

### Available Endpoints:
* **`POST /verify`**: Receives `{ "origin_id": "...", "policy_str": "...", "operation": {...} }` and returns the structured JSON with the security decision.
* **`POST /policies`**: Saves/registers a policy associated with an origin in the RAM cache.
* **`GET /policies/{origin_id}`**: Retrieves the policy from memory.
* **`POST /policies/review`**: Analyzes whether a policy YAML is safe (`SAFE`) or risky (`RISKY`).

---

## 5. Integrating with Real LLM (Gemini API)

If you configure the `GEMINI_API_KEY` environment variable, the FastAPI server will automatically instantiate `GeminiLLMAdapter` instead of the Mock, sending real prompts to the `gemini-2.5-flash` API and validating the JSON responses dynamically with Pydantic.

```bash
export GEMINI_API_KEY="your-gemini-api-key"
uvicorn adapters.primary.http_api:app --port 8000
```

---

## 6. Running in Container (Docker / AWS Simulation)

To build and run the application in an isolated container mimicking a real AWS ECS deployment:

```bash
# Build the image
docker build -t guard-policy-verifier .

# Run the container mapping port 8000
docker run -p 8000:8000 --env GEMINI_API_KEY="your-api-key" guard-policy-verifier
```

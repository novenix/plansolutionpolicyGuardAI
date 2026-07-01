import os
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any

# Cargar variables de entorno locales
load_dotenv()

from domain.models import Operation, VerificationResult
from domain.services import PolicyVerificationService
from adapters.secondary.gemini_adapter import GeminiLLMAdapter
from adapters.secondary.mock_adapter import MockLLMAdapter
from adapters.secondary.registry_adapter import InMemoryPolicyRegistry

app = FastAPI(
    title="Eve Guard Policy Verifier API",
    description="Microservicio de verificación de políticas mediante LLM y DLP bajo Arquitectura Hexagonal.",
    version="1.0.0"
)

# --- Inyección de Dependencias en el Arranque ---
# Instanciamos los adaptadores secundarios
api_key = os.environ.get("GEMINI_API_KEY")
if api_key:
    llm_adapter = GeminiLLMAdapter(api_key=api_key)
else:
    # Si no hay API Key configurada en las variables de entorno, usamos el simulador Mock por defecto
    llm_adapter = MockLLMAdapter()

registry_adapter = InMemoryPolicyRegistry()

# --- Modelos de Petición HTTP ---
class VerifyRequest(BaseModel):
    origin_id: str
    policy_str: Optional[str] = None  # Es opcional; si no viene, se busca en el registro
    operation: Operation

class RegisterPolicyRequest(BaseModel):
    origin_id: str
    policy_str: str

class ReviewRequest(BaseModel):
    policy_str: str

# --- Endpoints del Servicio ---

@app.post("/verify", response_model=VerificationResult, summary="Verifica una operación candidato contra la política de un origen.")
def verify_endpoint(payload: VerifyRequest):
    policy_str = payload.policy_str
    
    # Si no se envía la política directamente en el body, la buscamos en el registro en memoria
    if not policy_str:
        policy_str = registry_adapter.get_policy(payload.origin_id)
        if not policy_str:
            raise HTTPException(
                status_code=400, 
                detail=f"No se encontró ninguna política registrada para el origen '{payload.origin_id}' y no se envió una en la petición."
            )
            
    service = PolicyVerificationService(llm_client=llm_adapter)
    return service.verify_policy(
        origin_id=payload.origin_id,
        policy_str=policy_str,
        operation=payload.operation
    )

@app.post("/policies", summary="Registra o actualiza la política asignada a un origen.")
def register_policy_endpoint(payload: RegisterPolicyRequest):
    registry_adapter.register_policy(payload.origin_id, payload.policy_str)
    return {"status": "success", "message": f"Política registrada correctamente para el origen '{payload.origin_id}'."}

@app.get("/policies/{origin_id}", summary="Obtiene la política registrada para un origen.")
def get_policy_endpoint(origin_id: str):
    policy = registry_adapter.get_policy(origin_id)
    if not policy:
        raise HTTPException(status_code=404, detail=f"No se encontró política para el origen '{origin_id}'.")
    return {"origin_id": origin_id, "policy_str": policy}

@app.delete("/policies/{origin_id}", summary="Elimina la política de un origen.")
def delete_policy_endpoint(origin_id: str):
    success = registry_adapter.remove_policy(origin_id)
    if not success:
        raise HTTPException(status_code=404, detail=f"No se encontró política para el origen '{origin_id}' para eliminar.")
    return {"status": "success", "message": f"Política eliminada correctamente para el origen '{origin_id}'."}

@app.post("/policies/review", summary="Audita si una política dada es segura (SAFE) o riesgosa (RISKY).")
def review_endpoint(payload: ReviewRequest):
    service = PolicyVerificationService(llm_client=llm_adapter)
    return service.review_policy_safety(policy_str=payload.policy_str)

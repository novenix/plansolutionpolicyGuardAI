import os
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any

# Load local environment variables
load_dotenv()

from domain.models import Operation, VerificationResult
from domain.services import PolicyVerificationService
from adapters.secondary.gemini_adapter import GeminiLLMAdapter
from adapters.secondary.mock_adapter import MockLLMAdapter
from adapters.secondary.registry_adapter import InMemoryPolicyRegistry

app = FastAPI(
    title="Eve Guard Policy Verifier API",
    description="Policy verification microservice using LLM and DLP under Hexagonal Architecture.",
    version="1.0.0"
)

# --- Dependency Injection on Startup ---
# Instantiate secondary adapters
api_key = os.environ.get("GEMINI_API_KEY")
if api_key:
    llm_adapter = GeminiLLMAdapter(api_key=api_key)
else:
    # If no API Key is configured in environment variables, use the Mock simulator by default
    llm_adapter = MockLLMAdapter()

registry_adapter = InMemoryPolicyRegistry()

# --- HTTP Request Models ---
class VerifyRequest(BaseModel):
    origin_id: str
    policy_str: Optional[str] = None  # Optional; if not provided, searched in registry
    operation: Operation

class RegisterPolicyRequest(BaseModel):
    origin_id: str
    policy_str: str

class ReviewRequest(BaseModel):
    policy_str: str

# --- Service Endpoints ---

@app.post("/verify", response_model=VerificationResult, summary="Verifies a candidate operation against an origin's policy.")
def verify_endpoint(payload: VerifyRequest):
    policy_str = payload.policy_str
    
    # If policy is not sent directly in the body, look it up in the in-memory registry
    if not policy_str:
        policy_str = registry_adapter.get_policy(payload.origin_id)
        if not policy_str:
            raise HTTPException(
                status_code=400, 
                detail=f"No policy registered for origin '{payload.origin_id}' and none was provided in the request."
            )
            
    service = PolicyVerificationService(llm_client=llm_adapter)
    return service.verify_policy(
        origin_id=payload.origin_id,
        policy_str=policy_str,
        operation=payload.operation
    )

@app.post("/policies", summary="Registers or updates the policy assigned to an origin.")
def register_policy_endpoint(payload: RegisterPolicyRequest):
    registry_adapter.register_policy(payload.origin_id, payload.policy_str)
    return {"status": "success", "message": f"Policy successfully registered for origin '{payload.origin_id}'."}

@app.get("/policies/{origin_id}", summary="Gets the registered policy for an origin.")
def get_policy_endpoint(origin_id: str):
    policy = registry_adapter.get_policy(origin_id)
    if not policy:
        raise HTTPException(status_code=404, detail=f"No policy found for origin '{origin_id}'.")
    return {"origin_id": origin_id, "policy_str": policy}

@app.delete("/policies/{origin_id}", summary="Deletes the policy of an origin.")
def delete_policy_endpoint(origin_id: str):
    success = registry_adapter.remove_policy(origin_id)
    if not success:
        raise HTTPException(status_code=404, detail=f"No policy found for origin '{origin_id}' to delete.")
    return {"status": "success", "message": f"Policy successfully deleted for origin '{origin_id}'."}

@app.post("/policies/review", summary="Audits whether a given policy is safe (SAFE) or risky (RISKY).")
def review_endpoint(payload: ReviewRequest):
    service = PolicyVerificationService(llm_client=llm_adapter)
    return service.review_policy_safety(policy_str=payload.policy_str)

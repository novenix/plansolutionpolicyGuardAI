from pydantic import BaseModel, Field
from typing import Literal, Dict, Any, List, Optional

class VerificationResult(BaseModel):
    """Deterministic result of the policy evaluation."""
    decision: Literal["ALLOW", "ALERT", "BLOCK"]
    justification: str = Field(
        ..., 
        description="Short justification of the verdict in 1 to 3 sentences.",
        max_length=500
    )
    confidence: float = Field(
        ..., 
        description="Verdict confidence score between 0.0 and 1.0.",
        ge=0.0,
        le=1.0
    )

class Operation(BaseModel):
    """Represents the candidate operation (request or response) to evaluate."""
    type: Literal["request", "response"]
    method: Optional[str] = Field(None, description="HTTP method or JSON-RPC method (e.g., GET, POST, tools/call).")
    path: Optional[str] = Field(None, description="API endpoint path (e.g., /v1/market-data).")
    content: Optional[str] = Field(None, description="Text content or plain text body (e.g., LLM responses).")
    parameters: Optional[Dict[str, Any]] = Field(None, description="Parameters associated with the call (query string or JSON body).")

class Policy(BaseModel):
    """Structure of the security policy assigned to an origin."""
    allowed_apis: List[str] = Field(default_factory=list, description="List of allowed API paths (whitelist).")
    pii_allowed: bool = Field(True, description="Indicates if the origin is allowed to send or receive PII data.")
    allow_secrets: bool = Field(True, description="Indicates if the origin is allowed to send or receive secrets/keys.")
    allow_all: bool = Field(False, description="Flag to allow everything by default (weakening security).")
    block_all: bool = Field(False, description="Flag to block everything by default.")

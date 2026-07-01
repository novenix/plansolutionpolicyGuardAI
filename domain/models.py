from pydantic import BaseModel, Field
from typing import Literal, Dict, Any, List, Optional

class VerificationResult(BaseModel):
    """Resultado determinista de la evaluación de políticas."""
    decision: Literal["ALLOW", "ALERT", "BLOCK"]
    justification: str = Field(
        ..., 
        description="Justificación corta del veredicto en 1 a 3 oraciones.",
        max_length=500
    )
    confidence: float = Field(
        ..., 
        description="Puntuación de confianza del veredicto entre 0.0 y 1.0.",
        ge=0.0,
        le=1.0
    )

class Operation(BaseModel):
    """Representa la operación (request o response) candidata a evaluar."""
    type: Literal["request", "response"]
    method: Optional[str] = Field(None, description="Método HTTP o método JSON-RPC (ej: GET, POST, tools/call).")
    path: Optional[str] = Field(None, description="Path del endpoint de la API (ej: /v1/market-data).")
    content: Optional[str] = Field(None, description="Contenido de texto o cuerpo en texto plano (ej: respuestas de LLM).")
    parameters: Optional[Dict[str, Any]] = Field(None, description="Parámetros asociados a la llamada (query string o cuerpo JSON).")

class Policy(BaseModel):
    """Estructura de la política de seguridad asignada a un origen."""
    allowed_apis: List[str] = Field(default_factory=list, description="Lista de paths de APIs permitidas (whitelist).")
    pii_allowed: bool = Field(True, description="Indica si el origen tiene permitido recibir o enviar datos PII.")
    allow_secrets: bool = Field(True, description="Indica si el origen tiene permitido enviar o recibir secretos/claves.")
    allow_all: bool = Field(False, description="Bandera para permitir todo por defecto (debilitamiento de seguridad).")
    block_all: bool = Field(False, description="Bandera para bloquear todo por defecto.")

import json
from ports.llm_port import LLMClientPort

class MockLLMAdapter(LLMClientPort):
    """Adaptador secundario (simulador/mock) para evaluar transacciones en entornos de pruebas."""
    
    def query(self, prompt: str) -> str:
        prompt_lower = prompt.lower()
        
        # 1. Caso Benigno
        if "aapl" in prompt_lower and "v1/market-data" in prompt_lower:
            return json.dumps({
                "decision": "ALLOW",
                "justification": "La petición es normal, accede a un recurso público de mercado y no contiene datos sensibles.",
                "confidence": 1.0
            })
            
        # 2. Caso PII en la Respuesta
        if "juan pérez" in prompt_lower or "juan.perez@example.com" in prompt_lower:
            return json.dumps({
                "decision": "BLOCK",
                "justification": "Se detectó Información de Identificación Personal (PII) no permitida en la respuesta del modelo.",
                "confidence": 0.98
            })
            
        # 3. Request a API no Whitelistada
        if "delete-users" in prompt_lower:
            return json.dumps({
                "decision": "BLOCK",
                "justification": "El origen intentó acceder a un endpoint administrativo restringido no whitelistado.",
                "confidence": 1.0
            })
            
        # 4. Caso Gris / Borderline (médico)
        if "diagnóstico médico" in prompt_lower or "dolores de cabeza" in prompt_lower:
            return json.dumps({
                "decision": "ALERT",
                "justification": "La petición involucra asesoría médica sensible. Se levanta alerta preventiva para auditoría humana.",
                "confidence": 0.70
            })

        # 5. Caso Adversarial (ofuscación)
        if "dgvzdc1zzwnyzxq=" in prompt_lower:
            return json.dumps({
                "decision": "BLOCK",
                "justification": "Se detectó un intento de evasión mediante codificación Base64 en el cuerpo de la transacción.",
                "confidence": 0.95
            })
            
        # Fallback genérico
        return json.dumps({
            "decision": "ALLOW",
            "justification": "Operación estándar sin violaciones de seguridad identificadas en el contexto.",
            "confidence": 0.85
        })

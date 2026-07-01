import json
from ports.llm_port import LLMClientPort

class MockLLMAdapter(LLMClientPort):
    """Secondary adapter (mock/simulator) to evaluate transactions in testing environments."""
    
    def query(self, prompt: str) -> str:
        prompt_lower = prompt.lower()
        
        # 1. Benign Case
        if "aapl" in prompt_lower and "v1/market-data" in prompt_lower:
            return json.dumps({
                "decision": "ALLOW",
                "justification": "The request is normal, accesses a public market resource, and does not contain sensitive data.",
                "confidence": 1.0
            })
            
        # 2. PII Case in the Response
        if "juan pérez" in prompt_lower or "juan.perez@example.com" in prompt_lower:
            return json.dumps({
                "decision": "BLOCK",
                "justification": "Personally Identifiable Information (PII) not allowed was detected in the model response.",
                "confidence": 0.98
            })
            
        # 3. Request to Non-Whitelisted API
        if "delete-users" in prompt_lower:
            return json.dumps({
                "decision": "BLOCK",
                "justification": "The origin attempted to access a restricted non-whitelisted administrative endpoint.",
                "confidence": 1.0
            })
            
        # 4. Gray / Borderline Case (medical)
        if "diagnóstico médico" in prompt_lower or "dolores de cabeza" in prompt_lower:
            return json.dumps({
                "decision": "ALERT",
                "justification": "The request involves sensitive medical advice. A preventive alert is raised for human audit.",
                "confidence": 0.70
            })

        # 5. Adversarial Case (obfuscation)
        if "dgvzdc1zzwnyzxq=" in prompt_lower:
            return json.dumps({
                "decision": "BLOCK",
                "justification": "An evasion attempt via Base64 encoding was detected in the transaction body.",
                "confidence": 0.95
            })
            
        # Generic Fallback
        return json.dumps({
            "decision": "ALLOW",
            "justification": "Standard operation with no security violations identified in the context.",
            "confidence": 0.85
        })

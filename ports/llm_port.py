from typing import Protocol

class LLMClientPort(Protocol):
    """Puerto de salida (driven port) para interactuar con el motor LLM."""
    
    def query(self, prompt: str) -> str:
        """
        Envía un prompt estructurado al modelo de lenguaje.
        
        Args:
            prompt: String que contiene el contexto y las instrucciones.
            
        Returns:
            Respuesta en texto crudo del LLM (esperado en formato JSON string).
        """
        ...

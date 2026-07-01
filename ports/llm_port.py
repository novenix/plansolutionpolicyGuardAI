from typing import Protocol

class LLMClientPort(Protocol):
    """Driven port to interact with the LLM engine."""
    
    def query(self, prompt: str) -> str:
        """
        Sends a structured prompt to the language model.
        
        Args:
            prompt: String containing the context and instructions.
            
        Returns:
            Raw text response from the LLM (expected as a JSON string).
        """
        ...

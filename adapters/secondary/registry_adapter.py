from typing import Dict, Optional
from ports.registry_port import PolicyRegistryPort

class InMemoryPolicyRegistry(PolicyRegistryPort):
    """Implementación del puerto de persistencia de políticas guardando datos en RAM (diccionario)."""
    
    def __init__(self) -> None:
        self._registry: Dict[str, str] = {}
        
    def register_policy(self, origin_id: str, policy_str: str) -> None:
        self._registry[origin_id] = policy_str
        
    def get_policy(self, origin_id: str) -> Optional[str]:
        return self._registry.get(origin_id)
        
    def remove_policy(self, origin_id: str) -> bool:
        if origin_id in self._registry:
            del self._registry[origin_id]
            return True
        return False

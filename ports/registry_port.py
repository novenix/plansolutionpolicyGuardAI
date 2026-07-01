from typing import Protocol, Optional

class PolicyRegistryPort(Protocol):
    """Puerto de salida (driven port) para gestionar las políticas asociadas a los orígenes."""
    
    def register_policy(self, origin_id: str, policy_str: str) -> None:
        """Asocia una política en crudo (YAML/JSON) a un origen en el registro."""
        ...
        
    def get_policy(self, origin_id: str) -> Optional[str]:
        """Recupera la política en crudo de un origen."""
        ...
        
    def remove_policy(self, origin_id: str) -> bool:
        """Elimina la política asociada a un origen. Retorna True si existía."""
        ...

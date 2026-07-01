from typing import Protocol, Optional

class PolicyRegistryPort(Protocol):
    """Driven port to manage policies associated with origins."""
    
    def register_policy(self, origin_id: str, policy_str: str) -> None:
        """Associates a raw policy (YAML/JSON) to an origin in the registry."""
        ...
        
    def get_policy(self, origin_id: str) -> Optional[str]:
        """Retrieves the raw policy of an origin."""
        ...
        
    def remove_policy(self, origin_id: str) -> bool:
        """Removes the policy associated with an origin. Returns True if it existed."""
        ...

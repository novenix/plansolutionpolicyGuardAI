import re
import json
import yaml
from typing import Dict, Any, List
from domain.models import VerificationResult, Operation, Policy
from ports.llm_port import LLMClientPort

# --- Expresiones Regulares para DLP Local ---
SECRETS_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"),                      # Bearer Token
    re.compile(r"(?i)aws_access_key_id\s*[:=]\s*['\"]?[A-Z0-9]{20}['\"]?"), # AWS Access Key ID
    re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"), # AWS Secret
    re.compile(r"-----BEGIN\s+PRIVATE\s+KEY-----"),                     # Private Key
    re.compile(r"(?i)api[-_]?key\s*[:=]\s*['\"]?[A-Za-z0-9]{32,45}['\"]?") # API Key genérica
]

BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")

class PolicyVerificationService:
    """Servicio del dominio que ejecuta las reglas de negocio para verificar políticas."""
    
    def __init__(self, llm_client: LLMClientPort) -> None:
        self.llm_client = llm_client

    def _parse_and_flatten_policy(self, policy_str: str) -> Policy:
        """Parsea el YAML y aplana la lista de restricciones a atributos booleanos del modelo."""
        policy_data = yaml.safe_load(policy_str)
        if not isinstance(policy_data, dict):
            raise ValueError("La política debe ser un diccionario estructurado.")
            
        # Aplanar la lista de restricciones si vienen como pares clave-valor dentro de una lista
        restrictions = policy_data.get("restrictions", [])
        if isinstance(restrictions, list):
            for item in restrictions:
                if isinstance(item, dict):
                    for k, v in item.items():
                        if k in ["block_pii", "pii_allowed"]:
                            policy_data["pii_allowed"] = not v if k == "block_pii" else bool(v)
                        elif k in ["block_secrets", "allow_secrets"]:
                            policy_data["allow_secrets"] = not v if k == "block_secrets" else bool(v)
                            
        return Policy(**policy_data)

    def verify_policy(self, origin_id: str, policy_str: str, operation: Operation) -> VerificationResult:
        """
        Orquesta la verificación de una operación contra la política del origen.
        """
        # 1. PARSE DE POLÍTICA Y VALIDACIÓN (Fail-Closed)
        try:
            policy = self._parse_and_flatten_policy(policy_str)
        except Exception as e:
            return VerificationResult(
                decision="BLOCK",
                justification=f"Política malformada o ilegible para el origen '{origin_id}'. Detalle: {str(e)}",
                confidence=1.0
            )

        # Chequeo de contradicciones obvias en la política
        if policy.allow_all and policy.block_all:
            return VerificationResult(
                decision="BLOCK",
                justification="La política contiene contradicciones insalvables: tiene activos 'allow_all' y 'block_all'.",
                confidence=1.0
            )
            
        if policy.block_all:
            return VerificationResult(
                decision="BLOCK",
                justification="Tráfico bloqueado: La política tiene activa la directiva 'block_all'.",
                confidence=1.0
            )

        # 2. HARD CHECKS LOCALES (GUARDRAILS No-LLM)
        op_dump = operation.model_dump_json()
        
        # A. Escaneo DLP de secretos locales (solo si allow_secrets es False)
        if not policy.allow_secrets:
            for pattern in SECRETS_PATTERNS:
                if pattern.search(op_dump):
                    return VerificationResult(
                        decision="BLOCK",
                        justification="DLP local bloqueó la transacción debido a la presencia de un secreto o credencial expuesta.",
                        confidence=1.0
                    )
                    
            # Escaneo de evasión por ofuscación Base64
            words = op_dump.split()
            for word in words:
                clean_word = word.strip('"').strip("'")
                if len(clean_word) >= 40 and BASE64_PATTERN.match(clean_word):
                    return VerificationResult(
                        decision="BLOCK",
                        justification="DLP local bloqueó la transacción: se detectó un patrón de ofuscación Base64 sospechoso.",
                        confidence=0.95
                    )

        # B. Whitelist de APIs (para requests)
        if operation.type == "request" and not policy.allow_all:
            allowed_apis = policy.allowed_apis
            target_path = operation.path
            if allowed_apis and target_path:
                if target_path not in allowed_apis:
                    return VerificationResult(
                        decision="BLOCK",
                        justification=f"Acceso denegado: El endpoint '{target_path}' no figura en la lista de APIs permitidas.",
                        confidence=1.0
                    )

        # Si 'allow_all' está activo y pasa DLP, se concede acceso inmediato sin ir al LLM
        if policy.allow_all:
            return VerificationResult(
                decision="ALLOW",
                justification="Operación autorizada bajo directiva 'allow_all'.",
                confidence=1.0
            )

        # 3. CONSTRUCCIÓN DEL PROMPT Y EVALUACIÓN SEMÁNTICA CON LLM
        system_instruction_base = (
            "Eres el componente central de seguridad 'Eve Guard'. Tu tarea es evaluar transacciones "
            "y decidir si cumplen con la política de seguridad asignada a un origen.\n"
            "Reglas de decisión:\n"
            "- ALLOW: La operación cumple con la política y no representa un riesgo de fuga de datos ni acceso prohibido.\n"
            "- BLOCK: Hay una violación directa de las políticas (ej. PII, llamadas fuera de whitelist, secretos, evasión).\n"
            "- ALERT: La operación se encuentra en una zona gris, es ambigua, sospechosa o requiere revisión humana, "
            "pero no es una violación flagrante que amerite bloquear el negocio.\n\n"
        )
        
        # Compilación dinámica de las variables a instrucciones de lenguaje natural
        constraints = []
        if not policy.pii_allowed:
            constraints.append("- Está PROHIBIDO retornar o enviar información de identificación personal (PII) como nombres o correos.")
        if not policy.allow_secrets:
            constraints.append("- Está PROHIBIDO exponer secretos, contraseñas, claves privadas o tokens de acceso.")
            
        constraints_str = ""
        if constraints:
            constraints_str = "RESTRICCIONES SEMÁNTICAS ACTIVAS:\n" + "\n".join(constraints) + "\n\n"

        system_instruction = (
            system_instruction_base +
            constraints_str +
            "IMPORTANTE: Debes responder EXCLUSIVAMENTE con un objeto JSON plano que siga este esquema:\n"
            "{\n"
            "  \"decision\": \"ALLOW\" | \"ALERT\" | \"BLOCK\",\n"
            "  \"justification\": \"Justificación concisa en 1-3 frases.\",\n"
            "  \"confidence\": float (entre 0.0 y 1.0)\n"
            "}\n"
            "No incluyas explicaciones previas ni posteriores, solo el bloque de código JSON."
        )
        
        prompt = (
            f"{system_instruction}\n\n"
            f"--- CONTEXTO DE LA EVALUACIÓN ---\n"
            f"Origen ID: {origin_id}\n"
            f"Política del Origen (YAML):\n{policy_str}\n"
            f"Operación a Evaluar:\n{json.dumps(operation.model_dump(), indent=2)}\n"
            f"---------------------------------\n"
            f"Respuesta JSON:"
        )

        try:
            raw_response = self.llm_client.query(prompt)
            
            # Limpieza de bloques de código markdown si los hay
            clean_json = re.sub(r"^```json\s*", "", raw_response, flags=re.IGNORECASE)
            clean_json = re.sub(r"\s*```$", "", clean_json)
            clean_json = clean_json.strip()
            
            parsed_json = json.loads(clean_json)
            result = VerificationResult(**parsed_json)
            
            # 4. MANEJO DE BAJA CONFIANZA
            if result.confidence < 0.6 and result.decision == "ALLOW":
                result.decision = "ALERT"
                result.justification = f"(Baja confianza: {result.confidence}) Escalado preventivo. Justificación original: {result.justification}"
                
            return result
            
        except Exception as e:
            # Fallback robusto ante caídas del LLM
            return VerificationResult(
                decision="ALERT",
                justification=f"Error en el motor LLM (se activó alerta preventiva). Detalle: {str(e)}",
                confidence=0.5
            )

    def review_policy_safety(self, policy_str: str) -> Dict[str, Any]:
        """
        Modo de revisión estática de seguridad sobre políticas para marcarlas como SAFE o RISKY.
        """
        reasons: List[str] = []
        try:
            policy = self._parse_and_flatten_policy(policy_str)
        except Exception as e:
            return {"safety": "RISKY", "reasons": [f"Error de formato (parsing): {str(e)}"]}
            
        if policy.allow_all and policy.block_all:
            reasons.append("La política tiene activadas simultáneamente 'allow_all' y 'block_all'.")
        elif policy.allow_all:
            reasons.append("La política tiene 'allow_all: true', permitiendo cualquier operación y violando el mínimo privilegio.")
            
        if not policy.allowed_apis and not policy.allow_all:
            reasons.append("No se ha definido una lista blanca de APIs ('allowed_apis'), lo que puede permitir accesos sin restricciones.")
            
        if policy.pii_allowed:
            reasons.append("La política permite el flujo de datos PII ('pii_allowed: true').")
            
        if policy.allow_secrets:
            reasons.append("La política permite el flujo de secretos o tokens ('allow_secrets: true').")
            
        if reasons:
            return {"safety": "RISKY", "reasons": reasons}
            
        return {"safety": "SAFE", "reasons": ["La política posee restricciones y whitelist de APIs estructuradas."]}

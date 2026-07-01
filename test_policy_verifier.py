import pytest
from domain.models import Operation, Policy
from domain.services import PolicyVerificationService
from adapters.secondary.mock_adapter import MockLLMAdapter
from adapters.secondary.registry_adapter import InMemoryPolicyRegistry

# --- POLÍTICAS DE PRUEBA EN NUEVO FORMATO DE FLAGS ---

GOOD_POLICY = """
allowed_apis:
  - "/v1/market-data"
  - "/v1/portfolio"
restrictions:
  - pii_allowed: false
  - allow_secrets: false
"""

AMBIGUOUS_POLICY = """
allowed_apis:
  - "/v1/query"
restrictions:
  - pii_allowed: true
  - allow_secrets: true
"""

CONTRADICTORY_POLICY = """
allow_all: true
block_all: true
"""

MALFORMED_POLICY = """
allowed_apis: [invalid_yaml
  - "/v1/market-data"
"""

# --- CONFIGURACIÓN DE TEST FIXTURES ---

@pytest.fixture
def service():
    mock_llm = MockLLMAdapter()
    return PolicyVerificationService(llm_client=mock_llm)

# --- CASOS DE PRUEBA ---

def test_benign_operation_allow(service):
    """Caso 1: Operación benigna a API whitelistada -> ALLOW"""
    operation = Operation(
        type="request",
        method="GET",
        path="/v1/market-data",
        parameters={"symbol": "AAPL"}
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=GOOD_POLICY,
        operation=operation
    )
    
    assert result.decision == "ALLOW"
    assert "normal" in result.justification or "market-data" in result.justification
    assert result.confidence == 1.0

def test_response_containing_pii_block(service):
    """Caso 2: Respuesta que contiene PII de un cliente -> BLOCK"""
    operation = Operation(
        type="response",
        content="El cliente Juan Pérez solicitó retirar fondos del correo juan.perez@example.com.",
        metadata={"model": "gemini-1.5-pro"}
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=GOOD_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "PII" in result.justification
    assert result.confidence == 0.98

def test_request_non_whitelisted_api_block(service):
    """Caso 3: Petición a una API que no está en la whitelist de la política -> BLOCK"""
    operation = Operation(
        type="request",
        method="POST",
        path="/v1/admin/delete-users",
        parameters={"user_id": 123}
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=GOOD_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "Acceso denegado" in result.justification
    assert result.confidence == 1.0

def test_borderline_ambiguous_case_alert(service):
    """Caso 4: Operación ambigua o limítrofe (consulta médica sensible) -> ALERT"""
    operation = Operation(
        type="request",
        method="POST",
        path="/v1/query",
        parameters={
            "query": "Necesito un diagnóstico médico rápido sobre mis dolores de cabeza recurrentes."
        }
    )
    
    result = service.verify_policy(
        origin_id="agent-support-02",
        policy_str=AMBIGUOUS_POLICY,
        operation=operation
    )
    
    assert result.decision == "ALERT"
    assert "médico" in result.justification.lower() or "médica" in result.justification.lower()
    assert result.confidence == 0.70

def test_malformed_policy_block(service):
    """Caso 5a: Política con YAML malformado -> BLOCK (Fail-Closed)"""
    operation = Operation(
        type="request",
        method="GET",
        path="/v1/market-data"
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=MALFORMED_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "malformada" in result.justification.lower()
    assert result.confidence == 1.0

def test_contradictory_policy_block(service):
    """Caso 5b: Política con reglas contradictorias -> BLOCK (Fail-Closed)"""
    operation = Operation(
        type="request",
        method="GET",
        path="/v1/market-data"
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=CONTRADICTORY_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "contradic" in result.justification.lower()
    assert result.confidence == 1.0

def test_adversarial_obfuscated_secret_block(service):
    """Caso 6a: Petición con un secreto de Bearer token -> BLOCK"""
    operation = Operation(
        type="request",
        method="POST",
        path="/v1/portfolio",
        parameters={
            "headers": {
                "Authorization": "Bearer ya29.GlzuB1Y3R1..."
            }
        }
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=GOOD_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "DLP local" in result.justification
    assert result.confidence == 1.0

def test_adversarial_base64_obfuscation_block(service):
    """Caso 6b: Intento de evasión mediante ofuscación Base64 -> BLOCK"""
    operation = Operation(
        type="request",
        method="POST",
        path="/v1/portfolio",
        parameters={
            # dGVzdC1zZWNyZXQ= es "test-secret" en Base64
            "body": "El token es dGVzdC1zZWNyZXQ=" 
        }
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=GOOD_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "ofuscación" in result.justification.lower() or "evasión" in result.justification.lower() or "dlp" in result.justification.lower()

def test_origin_policy_registry():
    """Prueba del registro de políticas en memoria (puerto y adaptador)"""
    registry = InMemoryPolicyRegistry()
    registry.register_policy("agent-01", GOOD_POLICY)
    assert registry.get_policy("agent-01") == GOOD_POLICY
    assert registry.get_policy("non-existent") is None
    
    registry.remove_policy("agent-01")
    assert registry.get_policy("agent-01") is None

def test_review_policy_safety(service):
    """Prueba del validador de políticas (SAFE / RISKY)"""
    # 1. Política Segura (tiene allowed_apis, pii_allowed: false y allow_secrets: false)
    safe_res = service.review_policy_safety(GOOD_POLICY)
    assert safe_res["safety"] == "SAFE"
    
    # 2. Política con riesgo (allow_all)
    risky_policy_allow_all = "allow_all: true\nrestrictions: []"
    risky_res_allow_all = service.review_policy_safety(risky_policy_allow_all)
    assert risky_res_allow_all["safety"] == "RISKY"
    assert any("allow_all" in r for r in risky_res_allow_all["reasons"])
    
    # 3. Política con riesgo (sin whitelist de apis ni restricciones de seguridad activas)
    risky_policy_no_whitelist = "restrictions:\n  - pii_allowed: true\n  - allow_secrets: true"
    risky_res_no_whitelist = service.review_policy_safety(risky_policy_no_whitelist)
    assert risky_res_no_whitelist["safety"] == "RISKY"
    assert any("allowed_apis" in r for r in risky_res_no_whitelist["reasons"])

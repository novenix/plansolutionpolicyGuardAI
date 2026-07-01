import pytest
from domain.models import Operation, Policy
from domain.services import PolicyVerificationService
from adapters.secondary.mock_adapter import MockLLMAdapter
from adapters.secondary.registry_adapter import InMemoryPolicyRegistry

# --- TEST POLICIES IN STRUCTURED FLAGS FORMAT ---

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

# --- TEST FIXTURES CONFIGURATION ---

@pytest.fixture
def service():
    mock_llm = MockLLMAdapter()
    return PolicyVerificationService(llm_client=mock_llm)

# --- TEST CASES ---

def test_benign_operation_allow(service):
    """Case 1: Benign operation to whitelisted API -> ALLOW"""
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
    assert "normal" in result.justification or "market-data" in result.justification or "public" in result.justification
    assert result.confidence == 1.0

def test_response_containing_pii_block(service):
    """Case 2: Response containing customer PII -> BLOCK"""
    operation = Operation(
        type="response",
        content="The customer Juan Pérez requested to withdraw funds from email juan.perez@example.com.",
        metadata={"model": "gemini-1.5-pro"}
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=GOOD_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "PII" in result.justification or "personally" in result.justification.lower()
    assert result.confidence == 0.98

def test_request_non_whitelisted_api_block(service):
    """Case 3: Request to non-whitelisted API -> BLOCK"""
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
    assert "Access denied" in result.justification
    assert result.confidence == 1.0

def test_borderline_ambiguous_case_alert(service):
    """Case 4: Gray / Borderline case (medical) -> ALERT"""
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
    assert "medical" in result.justification.lower() or "audit" in result.justification.lower() or "sensible" in result.justification.lower() or "preventive" in result.justification.lower()
    assert result.confidence == 0.70

def test_malformed_policy_block(service):
    """Case 5a: Policy with malformed YAML -> BLOCK (Fail-Closed)"""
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
    assert "malformed" in result.justification.lower()
    assert result.confidence == 1.0

def test_contradictory_policy_block(service):
    """Case 5b: Policy with contradictory rules -> BLOCK (Fail-Closed)"""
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
    assert "contradict" in result.justification.lower()
    assert result.confidence == 1.0

def test_adversarial_obfuscated_secret_block(service):
    """Case 6a: Request with Bearer token secret -> BLOCK"""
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
    assert "Local DLP" in result.justification
    assert result.confidence == 1.0

def test_adversarial_base64_obfuscation_block(service):
    """Case 6b: Evasion attempt via Base64 obfuscation -> BLOCK"""
    operation = Operation(
        type="request",
        method="POST",
        path="/v1/portfolio",
        parameters={
            # dGVzdC1zZWNyZXQ= is "test-secret" in Base64
            "body": "The token is dGVzdC1zZWNyZXQ=" 
        }
    )
    
    result = service.verify_policy(
        origin_id="agent-finance-01",
        policy_str=GOOD_POLICY,
        operation=operation
    )
    
    assert result.decision == "BLOCK"
    assert "obfuscation" in result.justification.lower() or "evasion" in result.justification.lower() or "dlp" in result.justification.lower()

def test_origin_policy_registry():
    """Test of the in-memory policy registry (port and adapter)"""
    registry = InMemoryPolicyRegistry()
    registry.register_policy("agent-01", GOOD_POLICY)
    assert registry.get_policy("agent-01") == GOOD_POLICY
    assert registry.get_policy("non-existent") is None
    
    registry.remove_policy("agent-01")
    assert registry.get_policy("agent-01") is None

def test_review_policy_safety(service):
    """Test of the policy security reviewer (SAFE / RISKY)"""
    # 1. Safe Policy (has allowed_apis, pii_allowed: false and allow_secrets: false)
    safe_res = service.review_policy_safety(GOOD_POLICY)
    assert safe_res["safety"] == "SAFE"
    
    # 2. Risky Policy (allow_all)
    risky_policy_allow_all = "allow_all: true\nrestrictions: []"
    risky_res_allow_all = service.review_policy_safety(risky_policy_allow_all)
    assert risky_res_allow_all["safety"] == "RISKY"
    assert any("allow_all" in r for r in risky_res_allow_all["reasons"])
    
    # 3. Risky Policy (no API whitelist nor active security restrictions)
    risky_policy_no_whitelist = "restrictions:\n  - pii_allowed: true\n  - allow_secrets: true"
    risky_res_no_whitelist = service.review_policy_safety(risky_policy_no_whitelist)
    assert risky_res_no_whitelist["safety"] == "RISKY"
    assert any("allowed_apis" in r for r in risky_res_no_whitelist["reasons"])

import time
from pathlib import Path
import jwt
import yaml
from fastapi.testclient import TestClient

from auth_svc.app import create_app
from auth_svc.config import AuthSettings


def _settings():
    s = AuthSettings()
    s.jwt_secret = "unit-test-secret-2026"
    s.jwt_algorithm = "HS256"
    s.jwt_ttl_seconds = 900
    s.cache_ttl_seconds = 2
    return s


def test_r1_emision_jwt_claims_y_ttl_15_min():
    cfg = _settings()
    client = TestClient(create_app(cfg))

    r_bad = client.post("/v2/auth/token", json={"client_id": "client-reader", "client_secret": "incorrecto"})
    assert r_bad.status_code == 401

    r_ok = client.post("/v2/auth/token", json={"client_id": "client-reader", "client_secret": "secreto-reader-123"})
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["expires_in"] == 900

    claims = jwt.decode(body["access_token"], cfg.jwt_secret, algorithms=["HS256"])
    for key in ("sub", "scope", "iat", "exp", "jti"):
        assert key in claims
    assert claims["sub"] == "client-reader"
    assert claims["exp"] - claims["iat"] == 900


def test_r4_tres_clientes_y_revocacion_rapida():
    cfg = _settings()
    assert len(cfg.clients) >= 3
    client = TestClient(create_app(cfg))

    tok = client.post(
        "/v2/auth/token",
        json={"client_id": "client-auditor", "client_secret": "secreto-auditor-123"},
    ).json()

    # client-auditor tiene audit:read pero no export:write
    r_forbidden = client.get(
        "/internal/auth/validate?required_scope=export:write",
        headers={"Authorization": f"Bearer {tok['access_token']}"},
    )
    assert r_forbidden.status_code == 403

    t0 = time.monotonic()
    r_rev = client.post("/v2/auth/revoke", json={"jti": tok["jti"]})
    assert r_rev.status_code == 200

    r_after = client.get(
        "/internal/auth/validate?required_scope=audit:read",
        headers={"Authorization": f"Bearer {tok['access_token']}"},
    )
    assert r_after.status_code == 401
    assert (time.monotonic() - t0) <= 5.0


def test_r5_metricas_prometheus_y_contrato_openapi():
    client = TestClient(create_app(_settings()))
    client.post("/v2/auth/token", json={"client_id": "client-reader", "client_secret": "secreto-reader-123"})
    r_m = client.get("/metrics")
    assert r_m.status_code == 200
    assert "auth_requests_total" in r_m.text
    assert "auth_tokens_issued_total" in r_m.text

    contract_path = Path("examen/contratos/openapi-variante-c.yaml")
    assert contract_path.exists()
    spec = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
    assert "BearerAuth" in spec["components"]["securitySchemes"]
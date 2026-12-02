import base64
import json
import os
import subprocess
import time
import httpx
import jwt

GATEWAY_URL = os.environ.get("E2E_GATEWAY_URL", "http://127.0.0.1:18080")
JWT_SECRET = os.environ.get("E2E_JWT_SECRET", "examen-ci-secret-key-2026-32bytes-ok!")
COMPOSE_FILE = "examen/stubs/docker-compose.examen.yml"


def _get_token(client: httpx.Client, client_id: str, client_secret: str) -> dict:
    r = client.post(
        f"{GATEWAY_URL}/v2/auth/token",
        json={"client_id": client_id, "client_secret": client_secret},
    )
    assert r.status_code == 200, f"Error pidiendo token: {r.status_code} {r.text}"
    return r.json()


def test_t1_token_valido_200_y_sin_token_401():
    with httpx.Client(timeout=5.0) as client:
        # Sin token -> 401 con WWW-Authenticate: Bearer
        r_no_tok = client.get(f"{GATEWAY_URL}/v2/search")
        assert r_no_tok.status_code == 401
        assert "Bearer" in r_no_tok.headers.get("WWW-Authenticate", "")

        # Con token vÃ¡lido -> 200
        tok = _get_token(client, "client-reader", "secreto-reader-123")
        r_ok = client.get(
            f"{GATEWAY_URL}/v2/search",
            headers={"Authorization": f"Bearer {tok['access_token']}"},
        )
        assert r_ok.status_code == 200


def test_t2_vencido_payload_alterado_y_alg_none_dan_401():
    with httpx.Client(timeout=5.0) as client:
        now = int(time.time())

        # 1. Token vencido
        exp_tok = jwt.encode(
            {"sub": "client-reader", "scope": "search:read", "iat": now - 1000, "exp": now - 30, "jti": "exp-1"},
            JWT_SECRET,
            algorithm="HS256",
        )
        assert client.get(f"{GATEWAY_URL}/v2/search", headers={"Authorization": f"Bearer {exp_tok}"}).status_code == 401

        # 2. Byte del payload alterado
        valid_tok = _get_token(client, "client-reader", "secreto-reader-123")["access_token"]
        parts = valid_tok.split(".")
        raw_payload = bytearray(base64.urlsafe_b64decode(parts[1] + "=="))
        raw_payload[len(raw_payload) // 2] ^= 0x01
        parts[1] = base64.urlsafe_b64encode(bytes(raw_payload)).decode("utf-8").rstrip("=")
        tampered_tok = ".".join(parts)
        assert client.get(f"{GATEWAY_URL}/v2/search", headers={"Authorization": f"Bearer {tampered_tok}"}).status_code == 401

        # 3. alg: none
        h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        p = base64.urlsafe_b64encode(
            json.dumps({"sub": "client-reader", "scope": "search:read", "iat": now, "exp": now + 900, "jti": "none-1"}).encode()
        ).decode().rstrip("=")
        alg_none_tok = f"{h}.{p}."
        assert client.get(f"{GATEWAY_URL}/v2/search", headers={"Authorization": f"Bearer {alg_none_tok}"}).status_code == 401


def test_t4_scope_insuficiente_403_y_revocacion_en_menos_de_5s():
    with httpx.Client(timeout=5.0) as client:
        tok = _get_token(client, "client-reader", "secreto-reader-123")
        headers = {"Authorization": f"Bearer {tok['access_token']}"}

        # client-reader no tiene audit:read -> 403
        r_403 = client.get(f"{GATEWAY_URL}/v2/audit", headers=headers)
        assert r_403.status_code == 403

        # Funciona en /v2/search antes de revocar
        assert client.get(f"{GATEWAY_URL}/v2/search", headers=headers).status_code == 200

        # Revocar jti y verificar rechazo en <= 5s
        t0 = time.monotonic()
        r_rev = client.post(f"{GATEWAY_URL}/v2/auth/revoke", json={"jti": tok["jti"]})
        assert r_rev.status_code == 200

        r_after = client.get(f"{GATEWAY_URL}/v2/search", headers=headers)
        elapsed = time.monotonic() - t0
        assert r_after.status_code == 401
        assert elapsed <= 5.0


def test_t3_caida_auth_svc_protegidas_503_y_monolito_200():
    with httpx.Client(timeout=5.0) as client:
        tok = _get_token(client, "client-reader", "secreto-reader-123")
        headers = {"Authorization": f"Bearer {tok['access_token']}"}

        # Detener auth-svc
        subprocess.run(["docker", "compose", "-f", COMPOSE_FILE, "stop", "auth-svc"], check=True)
        try:
            # Ninguna peticiÃ³n a rutas protegidas debe devolver 200; deben responder 503
            for _ in range(3):
                r_prot = client.get(f"{GATEWAY_URL}/v2/search", headers=headers)
                assert r_prot.status_code == 503

            # El monolito sigue respondiendo 200
            r_mono = client.get(f"{GATEWAY_URL}/monolito/health")
            assert r_mono.status_code == 200
        finally:
            subprocess.run(["docker", "compose", "-f", COMPOSE_FILE, "start", "auth-svc"], check=True)
            time.sleep(2)

from datetime import datetime, timedelta, timezone
import json
import time
import uuid
from typing import Optional
import bcrypt
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
import jwt
from pydantic import BaseModel

from auth_svc.config import AuthSettings


class TokenRequest(BaseModel):
    client_id: str
    client_secret: str


class RevokeRequest(BaseModel):
    jti: str


def _log_json(level: str, client_id: str, jti: str, decision: str, detail: str = ""):
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "service": "auth-svc",
        "client_id": client_id or "unknown",
        "jti": jti or "none",
        "decision": decision,
        "detail": detail,
    }
    print(json.dumps(payload, ensure_ascii=False), flush=True)


def _unauthorized(detail: str, client_id: str = "unknown", jti: str = "none"):
    _log_json("warn", client_id, jti, "deny_401", detail)
    return JSONResponse(
        status_code=401,
        content={"error": "unauthorized", "detail": detail},
        headers={"WWW-Authenticate": "Bearer"},
    )


def _forbidden(detail: str, client_id: str = "unknown", jti: str = "none"):
    _log_json("warn", client_id, jti, "deny_403", detail)
    return JSONResponse(
        status_code=403,
        content={"error": "forbidden", "detail": detail},
    )


def create_app(settings: Optional[AuthSettings] = None) -> FastAPI:
    cfg = settings or AuthSettings()
    app = FastAPI(title="auth-svc", version="1.0.0")

    revoked_jtis: dict[str, float] = {}  # jti -> expires_at_epoch
    validation_cache: dict[str, tuple[float, int, dict]] = {}  # cache_key -> (exp_epoch, status_code, body)
    req_counters: dict[str, int] = {"allow": 0, "deny_401": 0, "deny_403": 0, "token_issued": 0, "token_error": 0}
    tokens_issued_total = 0

    def _is_revoked(jti: str) -> bool:
        now = time.time()
        expired = [k for k, exp_ts in revoked_jtis.items() if exp_ts <= now]
        for k in expired:
            revoked_jtis.pop(k, None)
        return jti in revoked_jtis

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "service": "auth-svc"}

    @app.get("/readyz")
    def readyz():
        return {"status": "ready", "service": "auth-svc"}

    @app.post("/v2/auth/token")
    def issue_token(req: TokenRequest):
        nonlocal tokens_issued_total
        client = cfg.clients.get(req.client_id)
        if not client:
            req_counters["token_error"] += 1
            _log_json("warn", req.client_id, "none", "token_denied", "client_id desconocido")
            raise HTTPException(status_code=401, detail="Credenciales invalidas")

        stored_hash = client["secret_hash"].encode("utf-8")
        if not bcrypt.checkpw(req.client_secret.encode("utf-8"), stored_hash):
            req_counters["token_error"] += 1
            _log_json("warn", req.client_id, "none", "token_denied", "secreto invalido")
            raise HTTPException(status_code=401, detail="Credenciales invalidas")

        now_dt = datetime.now(timezone.utc)
        exp_dt = now_dt + timedelta(seconds=cfg.jwt_ttl_seconds)
        jti = str(uuid.uuid4())
        scopes_str = " ".join(client.get("scopes", []))

        claims = {
            "sub": req.client_id,
            "scope": scopes_str,
            "iat": int(now_dt.timestamp()),
            "exp": int(exp_dt.timestamp()),
            "jti": jti,
        }
        token = jwt.encode(claims, cfg.jwt_secret, algorithm=cfg.jwt_algorithm)
        tokens_issued_total += 1
        req_counters["token_issued"] += 1
        _log_json("info", req.client_id, jti, "token_issued", f"scopes={scopes_str}")

        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": cfg.jwt_ttl_seconds,
            "jti": jti,
            "scope": scopes_str,
        }

    @app.post("/v2/auth/revoke")
    def revoke_token(req: RevokeRequest, authorization: Optional[str] = Header(default=None)):
        # Limpia caché de validación para que la revocación aplique en <= 5s (inmediata en auth-svc)
        validation_cache.clear()
        revoked_jtis[req.jti] = time.time() + cfg.jwt_ttl_seconds + 60
        _log_json("info", "admin", req.jti, "token_revoked", "jti agregado a lista de revocados")
        return {"status": "revoked", "jti": req.jti}

    @app.get("/internal/auth/validate")
    def validate_token(
        request: Request,
        required_scope: Optional[str] = Query(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        if not authorization or not authorization.startswith("Bearer "):
            req_counters["deny_401"] += 1
            return _unauthorized("Falta cabecera Authorization Bearer")

        raw_token = authorization.split(" ", 1)[1].strip()
        if not raw_token:
            req_counters["deny_401"] += 1
            return _unauthorized("Token vacio")

        # Rechazar explícitamente alg: none revisando encabezado sin verificar firma
        try:
            header = jwt.get_unverified_header(raw_token)
            alg = str(header.get("alg", "")).lower()
            if alg == "none" or not alg:
                req_counters["deny_401"] += 1
                return _unauthorized("Algoritmo JWT no permitido (alg none)")
        except Exception:
            req_counters["deny_401"] += 1
            return _unauthorized("Encabezado JWT malformado")

        cache_key = f"{raw_token}|{required_scope or ''}"
        now = time.time()
        if cfg.cache_ttl_seconds > 0 and cache_key in validation_cache:
            exp_cache, cached_status, cached_body = validation_cache[cache_key]
            if exp_cache > now:
                # Aun en caché, verificar si el jti fue revocado
                jti_peek = cached_body.get("jti", "")
                if jti_peek and _is_revoked(jti_peek):
                    validation_cache.pop(cache_key, None)
                    req_counters["deny_401"] += 1
                    return _unauthorized("Token revocado", cached_body.get("client_id", "unknown"), jti_peek)
                if cached_status == 200:
                    req_counters["allow"] += 1
                    _log_json("info", cached_body.get("client_id", "unknown"), jti_peek, "allow_cached", required_scope or "")
                    return JSONResponse(
                        status_code=200,
                        content=cached_body,
                        headers={
                            "X-Auth-Client-Id": cached_body.get("client_id", ""),
                            "X-Auth-Jti": jti_peek,
                        },
                    )
                return JSONResponse(status_code=cached_status, content=cached_body)
            validation_cache.pop(cache_key, None)

        try:
            payload = jwt.decode(
                raw_token,
                cfg.jwt_secret,
                algorithms=[cfg.jwt_algorithm],
                options={"require": ["sub", "scope", "iat", "exp", "jti"]},
            )
        except jwt.ExpiredSignatureError:
            req_counters["deny_401"] += 1
            return _unauthorized("Token vencido")
        except jwt.InvalidSignatureError:
            req_counters["deny_401"] += 1
            return _unauthorized("Firma JWT invalida")
        except Exception as exc:
            req_counters["deny_401"] += 1
            return _unauthorized(f"Token JWT invalido: {exc}")

        client_id = str(payload.get("sub", "unknown"))
        jti = str(payload.get("jti", "none"))

        if _is_revoked(jti):
            req_counters["deny_401"] += 1
            return _unauthorized("Token revocado", client_id, jti)

        granted_scopes = set(str(payload.get("scope", "")).split())
        if required_scope and required_scope not in granted_scopes:
            req_counters["deny_403"] += 1
            body_403 = {"error": "insufficient_scope", "required_scope": required_scope, "client_id": client_id, "jti": jti}
            if cfg.cache_ttl_seconds > 0:
                validation_cache[cache_key] = (now + min(cfg.cache_ttl_seconds, 30), 403, body_403)
            return _forbidden(f"Falta scope {required_scope}", client_id, jti)

        req_counters["allow"] += 1
        body_200 = {"valid": True, "client_id": client_id, "jti": jti, "scope": payload.get("scope", "")}
        if cfg.cache_ttl_seconds > 0:
            validation_cache[cache_key] = (now + min(cfg.cache_ttl_seconds, 30), 200, body_200)
        _log_json("info", client_id, jti, "allow", required_scope or "")

        return JSONResponse(
            status_code=200,
            content=body_200,
            headers={
                "X-Auth-Client-Id": client_id,
                "X-Auth-Jti": jti,
            },
        )

    @app.get("/metrics")
    def metrics():
        lines = [
            "# HELP auth_requests_total Total de decisiones de autenticacion/autorizacion por resultado",
            "# TYPE auth_requests_total counter",
        ]
        for result_label, count_val in req_counters.items():
            lines.append(f'auth_requests_total{{result="{result_label}"}} {count_val}')
        lines.extend([
            "# HELP auth_tokens_issued_total Total de tokens JWT emitidos",
            "# TYPE auth_tokens_issued_total counter",
            f"auth_tokens_issued_total {tokens_issued_total}",
        ])
        return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    return app
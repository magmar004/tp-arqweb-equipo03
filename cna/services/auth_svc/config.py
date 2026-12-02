import json
import os
from pathlib import Path
import bcrypt


def value(name, default=None):
    """Lee una variable de entorno o su ruta en NAME_FILE."""
    path = os.environ.get(name + "_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    result = os.environ.get(name, default)
    if result is None or result == "":
        raise ValueError(f"Falta configurar {name} o {name}_FILE")
    return result


def _default_clients_json():
    # Tres clientes de prueba con secretos hasheados con bcrypt (nunca en texto plano)
    samples = {
        "client-reader": {
            "secret_hash": bcrypt.hashpw(b"secreto-reader-123", bcrypt.gensalt()).decode("utf-8"),
            "scopes": ["search:read", "export:read"],
        },
        "client-auditor": {
            "secret_hash": bcrypt.hashpw(b"secreto-auditor-123", bcrypt.gensalt()).decode("utf-8"),
            "scopes": ["audit:read", "search:read"],
        },
        "client-exporter": {
            "secret_hash": bcrypt.hashpw(b"secreto-exporter-123", bcrypt.gensalt()).decode("utf-8"),
            "scopes": ["export:write", "export:read"],
        },
    }
    return json.dumps(samples)


class AuthSettings:
    def __init__(self):
        self.jwt_secret = value("JWT_SECRET", "dev-secret-change-in-prod")
        self.jwt_algorithm = value("JWT_ALGORITHM", "HS256")
        self.jwt_ttl_seconds = int(value("JWT_TTL_SECONDS", "900"))  # 15 minutos
        cache_ttl = int(value("CACHE_TTL_SECONDS", "15"))
        if cache_ttl < 0 or cache_ttl > 30:
            raise ValueError("CACHE_TTL_SECONDS debe estar entre 0 y 30 segundos")
        self.cache_ttl_seconds = cache_ttl
        raw_clients = value("AUTH_CLIENTS_JSON", _default_clients_json())
        parsed = json.loads(raw_clients)
        if len(parsed) < 3:
            raise ValueError("Se requieren al menos 3 clientes de prueba configurados")
        self.clients = parsed
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import httpx

AUTH_URL = os.environ.get("AUTH_SVC_URL", "http://auth-svc:8000")
BACKEND_URL = os.environ.get("BACKEND_STUB_URL", "http://backend-stub:8081")
MONOLITO_URL = os.environ.get("MONOLITO_STUB_URL", "http://monolito-stub:8080")
PORT = int(os.environ.get("GATEWAY_PORT", "8080"))

ROUTE_SCOPES = {
    "/v2/search": "search:read",
    "/v2/audit": "audit:read",
    "/v2/exports": "export:read",
}


class GatewayHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict, extra_headers: dict | None = None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]

        if path.startswith("/monolito"):
            sub_path = path[len("/monolito"):] or "/"
            try:
                with httpx.Client(timeout=3.0) as c:
                    r = c.get(f"{MONOLITO_URL}{sub_path}")
                self._send_json(r.status_code, r.json() if r.content else {"status": "ok"})
            except Exception:
                self._send_json(503, {"error": {"code": "service_unavailable", "message": "Monolito no disponible"}})
            return

        required_scope = ROUTE_SCOPES.get(path)
        if not required_scope:
            self._send_json(404, {"error": {"code": "not_found", "message": "Ruta no disponible"}})
            return

        auth_header = self.headers.get("Authorization", "")
        try:
            with httpx.Client(timeout=2.5) as c:
                vr = c.get(
                    f"{AUTH_URL}/internal/auth/validate",
                    params={"required_scope": required_scope},
                    headers={"Authorization": auth_header} if auth_header else {},
                )
        except Exception:
            self._send_json(503, {"error": {"code": "service_unavailable", "message": "auth-svc no disponible"}})
            return

        if vr.status_code == 401:
            self._send_json(
                401,
                {"error": {"code": "unauthorized", "message": "Token faltante, invalido, vencido o revocado."}},
                {"WWW-Authenticate": "Bearer"},
            )
            return

        if vr.status_code == 403:
            self._send_json(
                403,
                {"error": {"code": "forbidden", "message": "Permisos insuficientes (scope requerido faltante)."}},
            )
            return

        if vr.status_code != 200:
            self._send_json(503, {"error": {"code": "service_unavailable", "message": "Error validando token"}})
            return

        vdata = vr.json() if vr.content else {}
        try:
            with httpx.Client(timeout=3.0) as c:
                br = c.get(
                    f"{BACKEND_URL}{path}",
                    headers={
                        "X-Auth-Client-Id": str(vdata.get("client_id", "")),
                        "X-Auth-Jti": str(vdata.get("jti", "")),
                    },
                )
            self._send_json(br.status_code, br.json() if br.content else {"status": "ok"})
        except Exception:
            self._send_json(503, {"error": {"code": "service_unavailable", "message": "Backend no disponible"}})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length) if length > 0 else b"{}"

        if path in ("/v2/auth/token", "/v2/auth/revoke"):
            headers = {"Content-Type": "application/json"}
            if self.headers.get("Authorization"):
                headers["Authorization"] = self.headers["Authorization"]
            try:
                with httpx.Client(timeout=3.0) as c:
                    r = c.post(f"{AUTH_URL}{path}", content=raw_body, headers=headers)
                self._send_json(r.status_code, r.json() if r.content else {})
            except Exception:
                self._send_json(503, {"error": {"code": "service_unavailable", "message": "auth-svc no disponible"}})
            return

        self._send_json(404, {"error": {"code": "not_found", "message": "Ruta no disponible"}})

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), GatewayHandler).serve_forever()

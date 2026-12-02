#!/usr/bin/env bash
set -euo pipefail

mkdir -p resultados

python3 - <<'PY'
import json
import xml.etree.ElementTree as ET
from pathlib import Path

unit_xml = Path("resultados/unit.xml")
e2e_xml = Path("resultados/e2e.xml")

def check_passed(xml_path: Path, test_prefix: str) -> bool:
    if not xml_path.exists():
        return False
    tree = ET.parse(xml_path)
    cases = [c for c in tree.findall(".//testcase") if test_prefix in c.attrib.get("name", "")]
    if not cases:
        return False
    for c in cases:
        if c.find("failure") is not None or c.find("error") is not None:
            return False
    return True

r1 = check_passed(unit_xml, "test_r1") and check_passed(e2e_xml, "test_t1")
r2 = check_passed(e2e_xml, "test_t1") and check_passed(e2e_xml, "test_t2")
r3 = check_passed(e2e_xml, "test_t3")
r4 = check_passed(unit_xml, "test_r4") and check_passed(e2e_xml, "test_t4")
r5 = check_passed(unit_xml, "test_r5")

results = [
    {"id": "R1", "resultado": "pasa" if r1 else "falla", "detalle": "POST /v2/auth/token con bcrypt y JWT 15m (sub, scope, iat, exp, jti)"},
    {"id": "R2", "resultado": "pasa" if r2 else "falla", "detalle": "Proteccion /v2/* y 401 JSON + WWW-Authenticate: Bearer ante token ausente, vencido, alterado o alg:none"},
    {"id": "R3", "resultado": "pasa" if r3 else "falla", "detalle": "503 JSON ante caida de auth-svc y monolito respondiendo 200"},
    {"id": "R4", "resultado": "pasa" if r4 else "falla", "detalle": "Scopes (search:read, audit:read, export:write, export:read), 403 JSON y revocacion <= 5s"},
    {"id": "R5", "resultado": "pasa" if r5 else "falla", "detalle": "Metricas auth_requests_total y auth_tokens_issued_total en /metrics y logs JSON con client_id y jti"},
]

Path("resultados/verificacion.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("Generado resultados/verificacion.json:")
print(json.dumps(results, indent=2, ensure_ascii=False))

if not all(item["resultado"] == "pasa" for item in results):
    raise SystemExit(1)
PY